# Config and twelve-factor: env vs files vs a secret store, refusing to start, and never logging a secret

Author: Animesh Kumar Dubey

> Python 3.13 with FastAPI and pydantic 2, Spring Boot 4.2 (config trees, `@ConfigurationProperties`, Actuator), OpenBao 2.7.4 for the store. From this folder: `make test`; `make java`; `make run` / `make refuse` to watch it start and refuse.

Second lesson of [security/secrets](../). Builds on [01-finding-leaked-secrets](../01-finding-leaked-secrets/) (stop committing secrets); [03-dynamic-db-credentials-openbao](../03-dynamic-db-credentials-openbao/) replaces the static database password, [04-kubernetes-external-secrets](../04-kubernetes-external-secrets/) delivers the files on Kubernetes. Spring Boot 4 basics: [engineering-tutorials spring-boot-4](https://github.com/ani27051982/engineering-tutorials/tree/main/spring/spring-boot/spring-boot-4).

![Files, the OpenBao KV store and environment variables feed one settings loader; a missing secret stops the app with a message that names it; a valid config reaches the API and logs with every secret masked](docs/architecture.png)

*Rendered by `tools/render_diagrams.py` from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
flowchart LR
  F["files: ORDERS_X_FILE, /run/secrets"] --> L[settings loader]
  S["OpenBao KV: secret/orders"] --> L
  E["env: ORDERS_DB_PASSWORD"] --> L
  L -->|missing| R["refuse to start: names, no values, exit 78"]
  L -->|valid| A["/config, /actuator/env: masked"]
  A --> G["logs: password=[REDACTED]"]
```

## The problem

Twelve-factor says "store config in the environment". For secrets that advice leaks in ways the tests show:

| Where an env secret ends up | Shown by |
|---|---|
| every child process (`subprocess`, a shell-out, a crash reporter) | `test_environment_leaks_to_children_and_proc_files_do_not` |
| `/proc/<pid>/environ`, readable by the same user and by root | same test |
| `docker inspect` (and the Docker API, and `kubectl get pod -o yaml`) | `test_docker_inspect_shows_env_secrets_but_not_file_secrets` |

The frameworks leak too. A secret that fails validation is printed by the framework that rejected it:

```text
Binding to target ...NaiveSettings failed:
    Property: naive.paymentsApiKey
    Value: "k-5144e3f6"                     <- Spring Boot's failure report
    Reason: size must be between 16 and 2147483647
```

```text
Value should have at least 16 items after validation, not 11 [type=too_short, input_value='shortsecret', ...]   <- pydantic
```

Both appear on the first deploy with a truncated secret, in the log your whole team can read. And the oldest leak of all: `log.warning("connecting to postgresql://%s:%s@%s", user, password, host)`.

## When to use it and when not to

**Files** (`ORDERS_DB_PASSWORD_FILE=/run/secrets/db_password`, or a folder of files): the default for containers. Docker and Kubernetes mount secrets as files on tmpfs; only the path travels in the environment; a mounted Kubernetes Secret updates in place ([04](../04-kubernetes-external-secrets/)).

**A secret store** (OpenBao/Vault KV, AWS Secrets Manager): when the app can authenticate on its own (Kubernetes auth, IAM role) and you want audit logs and central rotation. Read once at start; for credentials that should expire use dynamic secrets ([03](../03-dynamic-db-credentials-openbao/)).

**Environment variables**: plain config (`ORDERS_DB_HOST`, `ORDERS_LOG_LEVEL`), local development, and platforms that only offer env (some PaaS). Fine for non-secrets, a last resort for secrets.

**Do not** give the app a fallback default for a secret ("changeme" in `application.yaml`): it starts in production with the default and nobody notices.

## Requirements

**Functional**

- Secrets are looked up in order: `*_FILE` pointer or secrets folder, then the store (when `ORDERS_BAO_ADDR` is set), then `ORDERS_*` variables. The first source with a value wins.
- A missing secret stops the app before it serves traffic. The message lists every missing secret and every place it looked; `python -m secrets_config12f` exits 78 (`EX_CONFIG`), so a supervisor does not restart it in a tight loop.
- A file secret that other users can read or write is refused (`InsecureSecretFile`).
- The app reads `secret/orders` from OpenBao when configured; the Java app reads a config tree (`orders.db-password` files).
- `/config` (both apps) and `/actuator/env/orders.db-password` show `******`.

**Non-functional**

- No secret value appears in any error, validation message, HTTP response or log line, including exception tracebacks and `user:password@host` URLs (tests use values generated per run and search every output for them).
- The redactor masks registered values first (longest first), then `Bearer ...`, URL passwords (with or without a user name; a user name alone, as in `https://<token>@github.com`, is masked too), and the value after `password=`, `api_key:`, `token=` and names that end in one of them (`ORDERS_DB_PASSWORD=`), quoted or not.

## How it works

**Python** ([python/secrets_config12f](python/secrets_config12f)). Sources share one interface, `get(name)` and `describe(name)`:

```python
class FileSource:
    def path(self, name):
        pointer = self.environ.get(f"{self.prefix}{name.upper()}_FILE")   # ORDERS_DB_PASSWORD_FILE
        if pointer:
            return Path(pointer)
        return self.folder / name if self.folder else None                 # /run/secrets/db_password
    def get(self, name):
        ...
        if mode & (stat.S_IROTH | stat.S_IWOTH):
            raise InsecureSecretFile(...)
```

The settings model keeps secrets as `SecretStr` (its `repr` and JSON are `**********`) and turns off pydantic's habit of echoing input:

```python
class Settings(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    db_password: SecretStr
    payments_api_key: SecretStr = Field(min_length=16)
```

`load_settings` collects every missing secret before failing, so one restart tells the operator everything. The log filter formats each record once (message, arguments and traceback), redacts it, and replaces the record's message when something had to go, so no handler or formatter downstream can print the original:

```python
def filter(self, record):
    message = record.getMessage()
    if record.exc_info:
        message += "\n" + "".join(traceback.format_exception(*record.exc_info)).rstrip()
    clean = redact(message, self.values)
    if record.exc_info or clean != message:
        record.msg, record.args, record.exc_info = clean, None, None
```

Where the filter hangs decides whether it runs. A filter on the root logger does not see records from child loggers, and one on root's handlers does nothing under uvicorn, which gives root no handler: Python then prints through a last-resort handler nobody filtered. `redact.install` therefore wraps the log record factory (`logging.setLogRecordFactory`), so every record is redacted as it is made, the access log's `GET /config?password=...` included. A test against `TestClient` cannot show the difference; `test_a_served_app_never_prints_a_secret` starts the real server and reads its output. One thing stays outside: `logging` adds the fields of `extra={...}` after the factory has run, so a formatter that prints them (most JSON formatters do) prints them as they are. Never put a secret there.

**Java** ([java](java)). Spring Boot already has the file source: `spring.config.import: "optional:configtree:${ORDERS_SECRETS_DIR:/run/secrets/}"` maps a file named `orders.db-password` to the property. The settings record ([OrdersSettings.java](java/src/main/java/dev/animesh/secobs/secrets/config/OrdersSettings.java)) uses `@NotBlank` (a missing value prints `Value: "null"`, which is safe) and checks the length itself, because `@Size` would print the value:

```java
public OrdersSettings {
    if (paymentsApiKey != null && !paymentsApiKey.isBlank() && paymentsApiKey.length() < MIN_KEY_LENGTH) {
        throw new IllegalArgumentException("orders.payments-api-key must be at least " + MIN_KEY_LENGTH + " characters");
    }
}
```

`logback-spring.xml` replaces the `%msg` and `%ex` converters with redacting ones, so every appender is covered:

```xml
<conversionRule conversionWord="msg" class="dev.animesh.secobs.secrets.config.RedactingMessageConverter"/>
<conversionRule conversionWord="ex" class="dev.animesh.secobs.secrets.config.RedactingThrowableConverter"/>
```

Actuator's `/actuator/env` sanitises every value by default (`show-values: never`); the test proves it, and `application.yaml` writes the default out so nobody flips it casually.

## Run it

```bash
make run          # Python app, secrets from ./.local-secrets (throwaway values, mode 0400)
make run-java     # the same folder as a Spring config tree
make refuse       # no secrets: prints what is missing, exit code 78
make unit regression integration java
```

## What the tests prove

| Level | File | Proves |
|---|---|---|
| unit | [tests/unit/test_config_sources_unit.py](tests/unit/test_config_sources_unit.py) | env, file (pointer and folder, mode check) and store sources; files win over env; every missing secret named with where it was looked for, no value; pydantic hides the input (and a naive model leaks it); env leaks to children and `/proc/<pid>/environ`, a `_FILE` pointer does not; CLI exit 0/78 |
| unit | [tests/unit/test_config_redaction_unit.py](tests/unit/test_config_redaction_unit.py) | redaction of values, `key=value`, JSON, URLs, bearer tokens and tracebacks, in linear time; `/config` masks; the startup log line has `[REDACTED]`; a running uvicorn prints no secret in its own, the access or the app's log; uvicorn refuses to start without a secret and prints no value |
| regression | [tests/regression/test_config_outputs.py](tests/regression/test_config_outputs.py) | the operator-facing error message, the masked config and four redacted log lines vs [golden](tests/regression/golden) |
| integration | [tests/integration/test_config_openbao.py](tests/integration/test_config_openbao.py) | the app reads `secret/orders` from a real OpenBao and reports `store orders#...` as the source; `docker inspect` shows an env secret and not a mounted file secret |
| java | [ConfigWebTest.java](java/src/test/java/dev/animesh/secobs/secrets/config/ConfigWebTest.java), [StartupTest.java](java/src/test/java/dev/animesh/secobs/secrets/config/StartupTest.java), [RedactorTest.java](java/src/test/java/dev/animesh/secobs/secrets/config/RedactorTest.java) | masked `/config` and `/actuator/env`; refusal without a secret; `@Size` prints the key, our check does not; config tree files bind; Logback converters redact messages and stack traces |

## Failure modes

| What breaks | How the lesson shows it | Fix |
|---|---|---|
| Secret in a child process or crash dump | env inherited, visible in `/proc` | files or a store; pass only the path |
| Secret in `docker inspect` / pod spec | busybox with `-e` | mount a file, reference a Secret |
| Validation error prints the secret | `@Size` and pydantic default | `hide_input_in_errors`, own checks with property-only messages |
| App starts with a missing or default secret | no default, refusal with exit 78 | required fields, no fallbacks, `EX_CONFIG` so the orchestrator does not hot-loop |
| Password logged in a connection URL | `connecting to postgresql://orders:...@` | redact each record as it is made (Python), a converter in every pattern (Logback) |
| Secret file readable by everyone | mode 0644 refused | `defaultMode: 0400` and `fsGroup` on Kubernetes, `chmod 400` elsewhere |
| `/actuator/env` publishes values | `show-values: never` | keep the default; never expose `env` publicly |

## Real-world notes

- Redaction by value catches what patterns cannot (a password in a SQL error, a key in an XML body); patterns catch secrets the app never registered. Use both, and treat a redaction hit as a bug to fix at the call site.
- Log pipelines (Fluent Bit, the OpenTelemetry Collector) can redact too; it is defence in depth, not a substitute, because the line has already left the process and may have been written to disk.
- Twelve-factor's real point is "config separate from code and per deploy"; files and stores satisfy it. Kubernetes, Docker Swarm, systemd (`LoadCredential=`) and Cloud Run all deliver secrets as files for the reasons above.
- Reading a store at start couples startup to the store's availability. Teams cache with a short TTL, or let an agent or operator write files ([04](../04-kubernetes-external-secrets/)) so the app only reads disk.
