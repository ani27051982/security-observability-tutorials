// Defence tests: every A07 attack that works on the vulnerable service is stopped by the fixed one.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a07.fixed;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.web.server.ResponseStatusException;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = "auth.pbkdf2-iterations=20000")
@AutoConfigureMockMvc
@Import(TestSupport.Clocks.class)
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)   // fresh counters per test
class LoginDefenceTest {
    static final String ALICE_PW = "correct-horse-battery-staple-9";

    @Autowired MockMvc mvc;
    @Autowired AuthController auth;
    @Autowired TestSupport.MutableClock clock;
    @LocalServerPort int port;

    private ResultActions login(String user, String password, MockHttpSession session) throws Exception {
        var req = post("/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"" + user + "\",\"password\":\"" + password + "\"}");
        return mvc.perform(session == null ? req : req.session(session));
    }

    /** Logs in and returns the session the server created (login replaces any session it was given). */
    private MockHttpSession loggedIn() throws Exception {
        return loggedIn("alice", ALICE_PW);
    }

    private MockHttpSession loggedIn(String user, String password) throws Exception {
        var result = login(user, password, new MockHttpSession()).andExpect(status().isOk()).andReturn();
        return (MockHttpSession) result.getRequest().getSession(false);
    }

    private ResultActions mfa(MockHttpSession s, String code) throws Exception {
        return mvc.perform(post("/mfa").session(s).contentType(MediaType.APPLICATION_JSON).content("{\"code\":\"" + code + "\"}"));
    }

    private String code(long offsetSeconds) {
        return Totp.at(auth.totpSecret("alice"), clock.now.getEpochSecond() + offsetSeconds);
    }

    /** n codes that no accepted time step (one either side of now) would match. */
    private List<String> wrongCodes(int n) {
        List<String> valid = List.of(code(-30), code(0), code(30));
        List<String> codes = new ArrayList<>();
        for (int i = 0; codes.size() < n; i++) {
            String guess = String.format("%06d", i);
            if (!valid.contains(guess)) codes.add(guess);
        }
        return codes;
    }

    /** What an attacker who has the password does: five guesses, log in again, five more. */
    private List<Integer> guessWithNewLogins(int n) throws Exception {
        List<Integer> statuses = new ArrayList<>();
        MockHttpSession s = null;
        for (String guess : wrongCodes(n)) {
            if (statuses.size() % 5 == 0) s = loggedIn();
            statuses.add(mfa(s, guess).andReturn().getResponse().getStatus());
        }
        return statuses;
    }

    private String url(String path) {
        return "http://127.0.0.1:" + port + path;
    }

    @Test
    void credentialStuffingHitsTheClientThrottleBeforeTheMatch() throws Exception {
        List<Integer> codes = new ArrayList<>();
        for (int i = 0; i < 20; i++) codes.add(login("user" + i, "hunter2", null).andReturn().getResponse().getStatus());
        for (int i = 0; i < 4; i++) codes.add(login("alice", "guess" + i, null).andReturn().getResponse().getStatus());
        assertThat(codes.subList(0, 20)).containsOnly(401);
        assertThat(codes.subList(20, 24)).containsOnly(429);
        login("bob", "Password1", null).andExpect(status().isTooManyRequests()).andExpect(header().string("Retry-After", "600"));
    }

    @Test
    void genericMessageForEveryFailure() throws Exception {
        login("nobody", "x", null).andExpect(jsonPath("$.detail").value("invalid username or password"));
        login("alice", "x", null).andExpect(jsonPath("$.detail").value("invalid username or password"));
    }

    @Test
    void lockoutIsTheSameForRealAndUnknownUsersAndExpires() throws Exception {
        for (String name : List.of("alice", "nobody")) {
            for (int i = 0; i < 5; i++) login(name, "wrong-password", null).andExpect(status().isUnauthorized());
            login(name, "wrong-password", null).andExpect(status().isTooManyRequests()).andExpect(header().string("Retry-After", "900"));
        }
        login("alice", ALICE_PW, null).andExpect(status().isTooManyRequests());
        clock.now = clock.now.plus(Duration.ofMinutes(15));
        login("alice", ALICE_PW, null).andExpect(status().isOk());
    }

    @Test
    void correctLoginsDoNotUseUpTheClientThrottle() throws Exception {
        for (int i = 0; i < 25; i++) login("alice", ALICE_PW, null).andExpect(status().isOk());
    }

    @Test
    void parallelGuessesDoNotSlipPastTheLockout() throws Exception {
        Callable<Integer> guess = () -> login("alice", "wrong-password", null).andReturn().getResponse().getStatus();
        List<Integer> codes = TestSupport.inParallel(Collections.nCopies(15, guess));
        assertThat(codes).containsOnly(401, 429);
        assertThat(Collections.frequency(codes, 401)).isEqualTo(5);     // the attempt is counted before the hash, not after
    }

    @Test
    void unknownUserCostsOneHashToo() throws Exception {
        long[] known = new long[7], unknown = new long[7];
        for (int i = 0; i < 7; i++) {                                    // in turns: JIT warm-up and a busy machine hit both
            known[i] = timed("alice");
            unknown[i] = timed("nobody");
        }
        assertThat((double) median(known) / median(unknown)).isBetween(0.5, 2.0);
    }

    private long timed(String user) throws Exception {
        clock.now = clock.now.plus(Duration.ofMinutes(16));              // stay under the lockout
        long start = System.nanoTime();
        login(user, "not-the-password", null).andExpect(status().isUnauthorized());
        return System.nanoTime() - start;
    }

    private static long median(long[] t) {
        java.util.Arrays.sort(t);
        return t[t.length / 2];
    }

    @ParameterizedTest
    @CsvSource({"123456,12 to 128", "Password123!,common passwords", "CORRECT-HORSE-BATTERY-STAPLE,common passwords",
                "carol-was-here-2026,must not contain"})
    void weakPasswordsAreRejected(String password, String reason) throws Exception {
        mvc.perform(post("/register").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"carol\",\"password\":\"" + password + "\"}"))
                .andExpect(status().is(422)).andExpect(jsonPath("$.detail").value(org.hamcrest.Matchers.containsString(reason)));
    }

    @Test
    void twoRegistrationsAtOnceKeepTheFirstPassword() throws Exception {
        for (int round = 0; round < 10; round++) {
            String user = "carol" + round;
            CyclicBarrier together = new CyclicBarrier(2);
            List<Callable<String>> jobs = new ArrayList<>();
            for (String password : List.of("plum-tractor-anvil-77", "someone-else-entirely-5")) {
                jobs.add(() -> {
                    together.await();
                    try {
                        auth.register(new AuthController.Credentials(user, password));
                        return password;
                    } catch (ResponseStatusException e) {
                        assertThat(e.getStatusCode().value()).isEqualTo(409);
                        return null;
                    }
                });
            }
            List<String> accepted = new ArrayList<>();
            try (ExecutorService pool = Executors.newFixedThreadPool(2)) {
                for (Future<String> f : pool.invokeAll(jobs)) if (f.get() != null) accepted.add(f.get());
            }
            assertThat(accepted).as("round %d", round).hasSize(1);
            login(user, accepted.getFirst(), null).andExpect(status().isOk());
        }
    }

    @Test
    void longUniquePassphraseIsAccepted() throws Exception {
        String body = "{\"username\":\"carol\",\"password\":\"plum-tractor-anvil-77\"}";
        mvc.perform(post("/register").contentType(MediaType.APPLICATION_JSON).content(body)).andExpect(status().isCreated());
        mvc.perform(post("/register").contentType(MediaType.APPLICATION_JSON).content(body)).andExpect(status().isConflict());
        assertThat(AuthController.passwordProblem("dave", "x".repeat(129))).contains("12 to 128");
    }

    @Test
    void meNeedsTheSecondFactorAndTheIdChangesAfterIt() throws Exception {
        MockHttpSession planted = new MockHttpSession();
        var result = login("alice", ALICE_PW, planted).andExpect(jsonPath("$.mfa_required").value(true)).andReturn();
        assertThat(planted.isInvalid()).isTrue();                        // the session it came with is gone
        MockHttpSession s = (MockHttpSession) result.getRequest().getSession(false);
        mvc.perform(get("/me").session(s)).andExpect(status().isUnauthorized());
        String before = s.getId();
        mfa(s, code(0)).andExpect(jsonPath("$.mfa").value(true));
        assertThat(s.getId()).isNotEqualTo(before);
        mvc.perform(get("/me").session(s)).andExpect(jsonPath("$.user").value("alice"));
        mfa(s, "123456").andExpect(status().isUnauthorized());          // already authenticated
    }

    @Test
    void neighbouringStepWorksAndReplayDoesNot() throws Exception {
        MockHttpSession s = loggedIn();
        String previous = code(-30);
        mfa(s, previous).andExpect(status().isOk());
        mvc.perform(post("/logout").session(s)).andExpect(status().isNoContent());
        MockHttpSession again = loggedIn();
        mfa(again, previous).andExpect(status().isUnauthorized());
    }

    @Test
    void fiveWrongCodesEndTheSession() throws Exception {
        MockHttpSession s = loggedIn();
        String right = code(0);
        int sent = 0;
        for (int i = 0; sent < 5; i++) {
            String guess = String.format("%06d", i);
            if (guess.equals(right) || guess.equals(code(-30)) || guess.equals(code(30))) continue;
            ResultActions r = mfa(s, guess).andExpect(status().isUnauthorized());
            if (++sent == 5) r.andExpect(jsonPath("$.detail").value("too many wrong codes, log in again"));
        }
        assertThat(s.isInvalid()).isTrue();
    }

    @Test
    void codeGuessesStopAfterTenHoweverOftenTheAttackerLogsIn() throws Exception {
        MockHttpSession owner = loggedIn();
        mfa(owner, code(0)).andExpect(status().isOk());
        clock.now = clock.now.plusSeconds(60);
        List<Integer> codes = guessWithNewLogins(30);
        assertThat(codes.subList(0, 10)).containsOnly(401);
        assertThat(codes.subList(10, 30)).containsOnly(429);
        mfa(loggedIn(), code(0)).andExpect(status().isTooManyRequests())   // a hit does not count now
                .andExpect(header().string("Retry-After", "86400")).andExpect(jsonPath("$.detail").value("too many wrong codes"));
        mvc.perform(get("/me").session(owner)).andExpect(status().isOk());  // finished MFA before: not affected
        String bobs = Totp.at(auth.totpSecret("bob"), clock.now.getEpochSecond());
        mfa(loggedIn("bob", "Password1"), bobs).andExpect(status().isOk()); // counted per user
    }

    @Test
    void wrongCodesAreForgottenAfterADayOrARightCode() throws Exception {
        assertThat(guessWithNewLogins(9)).containsOnly(401);
        mfa(loggedIn(), code(0)).andExpect(status().isOk());               // the 10th try, right
        clock.now = clock.now.plusSeconds(60);
        assertThat(guessWithNewLogins(10)).containsOnly(401);
        clock.now = clock.now.plusSeconds(60);
        mfa(loggedIn(), code(0)).andExpect(status().isTooManyRequests()).andExpect(header().string("Retry-After", "86340"));
        clock.now = clock.now.plusSeconds(86340);
        mfa(loggedIn(), code(0)).andExpect(status().isOk());
    }

    @Test
    void parallelSessionsShareOneCountOfWrongCodes() throws Exception {
        List<String> guesses = wrongCodes(4);
        List<Callable<List<Integer>>> browsers = new ArrayList<>();
        for (int i = 0; i < 6; i++) {
            MockHttpSession s = loggedIn();
            browsers.add(() -> {
                List<Integer> codes = new ArrayList<>();
                for (String guess : guesses) codes.add(mfa(s, guess).andReturn().getResponse().getStatus());
                return codes;
            });
        }
        clock.readMillis = 5;
        List<Integer> codes = TestSupport.inParallel(browsers).stream().flatMap(List::stream).toList();
        assertThat(codes).hasSize(24).containsOnly(401, 429);
        assertThat(Collections.frequency(codes, 401)).isEqualTo(10);
    }

    @Test
    void parallelGuessesInOneSessionStopAtFiveOverRealHttp() throws Exception {
        String sid = TestSupport.cookie(TestSupport.send("POST", url("/login"),
                "{\"username\":\"alice\",\"password\":\"" + ALICE_PW + "\"}", null));
        List<Callable<String>> guesses = new ArrayList<>();
        for (String guess : wrongCodes(9)) {
            guesses.add(() -> {
                var r = TestSupport.send("POST", url("/mfa"), "{\"code\":\"" + guess + "\"}", sid);
                return r.statusCode() + " " + r.body();
            });
        }
        clock.readMillis = 5;
        List<String> answers = TestSupport.inParallel(guesses);
        assertThat(answers).allMatch(a -> a.startsWith("401"));
        assertThat(answers).filteredOn(a -> a.contains("wrong code\"")).hasSize(4);
        assertThat(answers).filteredOn(a -> a.contains("too many wrong codes, log in again")).hasSize(1);
        assertThat(answers).filteredOn(a -> a.contains("log in first")).hasSize(4);
    }

    /** A missing field is the caller's mistake: 422 as in Python, not a NullPointerException and a 500. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {"/login|{}", "/login|{\"username\":\"alice\"}", "/login|{\"username\":null,\"password\":\"x\"}",
            "/register|{\"username\":\"carol\"}", "/register|{\"password\":\"plum-tractor-anvil-77\"}", "/mfa|{}", "/mfa|{\"code\":null}"})
    void missingFieldsAreRefused(String path, String body) throws Exception {
        var request = post(path).contentType(MediaType.APPLICATION_JSON).content(body);
        mvc.perform(path.equals("/mfa") ? request.session(loggedIn()) : request)
                .andExpect(status().is(422)).andExpect(jsonPath("$.detail").value(org.hamcrest.Matchers.endsWith("required")));
    }

    @Test
    void longNamesAreRefusedBeforeTheyAreRemembered() throws Exception {
        login("x".repeat(128), "wrong", null).andExpect(status().isUnauthorized());
        login("x".repeat(129), "wrong", null).andExpect(status().is(422));
    }

    @Test
    void endpointsNeedASession() throws Exception {
        mvc.perform(get("/me")).andExpect(status().isUnauthorized());
        mvc.perform(post("/mfa").contentType(MediaType.APPLICATION_JSON).content("{\"code\":\"1\"}")).andExpect(status().isUnauthorized());
        mvc.perform(post("/logout")).andExpect(status().isNoContent());
        mvc.perform(get("/healthz")).andExpect(jsonPath("$.status").value("ok"));
        mvc.perform(get("/login")).andExpect(jsonPath("$.form").exists());
    }

    @Test
    void plantedSessionDiesAtLoginOverRealHttp() throws Exception {
        assertThat(TestSupport.send("GET", url("/login"), null, null).headers().firstValue("set-cookie")).isEmpty();
        var attackerLogin = TestSupport.send("POST", url("/login"), "{\"username\":\"bob\",\"password\":\"Password1\"}", null);
        String planted = TestSupport.cookie(attackerLogin);                     // a valid id: the attacker's own login
        String header = attackerLogin.headers().firstValue("set-cookie").orElseThrow();
        assertThat(planted).startsWith("__Host-sid=");
        assertThat(header).contains("Secure").contains("HttpOnly").contains("SameSite=Lax").contains("Path=/").doesNotContain("Domain");
        var victim = TestSupport.send("POST", url("/login"), "{\"username\":\"alice\",\"password\":\"" + ALICE_PW + "\"}", planted);
        assertThat(victim.statusCode()).isEqualTo(200);
        assertThat(TestSupport.cookie(victim)).isNotEqualTo(planted);
        assertThat(TestSupport.send("GET", url("/me"), null, planted).statusCode()).isEqualTo(401);
    }

    @Test
    void sessionIdInTheUrlIsIgnoredOverRealHttp() throws Exception {
        String id = TestSupport.cookie(TestSupport.send("POST", url("/login"), "{\"username\":\"bob\",\"password\":\"Password1\"}", null)).split("=")[1];
        var victim = TestSupport.send("POST", url("/login;jsessionid=" + id), "{\"username\":\"alice\",\"password\":\"" + ALICE_PW + "\"}", null);
        assertThat(TestSupport.cookie(victim)).isNotEqualTo("__Host-sid=" + id);
    }

    @Test
    void mainStartsAndStops() {
        var ctx = org.springframework.boot.SpringApplication.run(AuthApplication.class, "--server.port=0", "--auth.pbkdf2-iterations=1000");
        assertThat(ctx.isRunning()).isTrue();
        ctx.close();
    }
}
