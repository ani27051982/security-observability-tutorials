// The account entity: email and display_name belong to the user; the rest only to the server.
// Jackson can set every property that has a setter: that is the whole vulnerability.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.api.massassign;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.LinkedHashMap;
import java.util.Map;

public class Account {
    private long id;
    private String email;
    @JsonProperty("display_name")
    private String displayName;
    private String role = "user";
    @JsonProperty("is_verified")
    private boolean verified;
    @JsonProperty("credit_cents")
    private long creditCents;
    @JsonProperty("org_id")
    private long orgId = 1;

    public long getId() {
        return id;
    }

    public void setId(long id) {
        this.id = id;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public String getDisplayName() {
        return displayName;
    }

    public void setDisplayName(String displayName) {
        this.displayName = displayName;
    }

    public String getRole() {
        return role;
    }

    public void setRole(String role) {
        this.role = role;
    }

    public boolean isVerified() {
        return verified;
    }

    public void setVerified(boolean verified) {
        this.verified = verified;
    }

    public long getCreditCents() {
        return creditCents;
    }

    public void setCreditCents(long creditCents) {
        this.creditCents = creditCents;
    }

    public long getOrgId() {
        return orgId;
    }

    public void setOrgId(long orgId) {
        this.orgId = orgId;
    }

    public Map<String, Object> view() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("email", email);
        m.put("display_name", displayName);
        m.put("role", role);
        m.put("is_verified", verified);
        m.put("credit_cents", creditCents);
        m.put("org_id", orgId);
        return m;
    }
}
