package phishdet.account;

import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.ExitCodeGenerator;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

import phishdet.account.IdpException.BadPassword;
import phishdet.account.IdpException.PoolTier;
import phishdet.account.IdpException.Taken;
import phishdet.config.Env;
import phishdet.log.EventLog;

/**
 * The one-shot job (profile {@code first-admin}) that prepares the user pool: it turns session tracking on, then makes
 * the organisation ORG_NAME with its three role groups and its first admin ORG_ADMIN, whose temporary password is
 * ORG_ADMIN_PASSWORD. Running it again is safe: it finishes a run that broke off, and never changes the password or the
 * role of an account that has one. Without ORG_NAME and ORG_ADMIN it only turns the tracking on.
 */
@Component
@Profile("first-admin")
public final class FirstAdmin implements ApplicationRunner, ExitCodeGenerator {

    private final Env env;
    private final Cognito cognito;
    private int exitCode;

    public FirstAdmin(Env env, Cognito cognito) {
        this.env = env;
        this.cognito = cognito;
    }

    @Override
    public int getExitCode() {
        return exitCode;
    }

    @Override
    public void run(ApplicationArguments args) {
        try (var calls = cognito.forJob()) {
            // First: no person exists before it, so no token without a session id is ever given out.
            calls.turnOnSessionTracking();
            EventLog.info("session_tracking_on", "max_per_user", Cognito.MAX_SESSIONS);
            if (!env.isSet("ORG_NAME") && !env.isSet("ORG_ADMIN")) {
                EventLog.info("organisation_refused", "reason", "not_configured");
                return;
            }
            var problem = problem();
            if (problem != null) {
                refuse(problem);
                return;
            }
            makeOrganisation(calls, env.get("ORG_NAME", ""));
        } catch (PoolTier lite) {
            refuse("pool_tier");
        } catch (BadPassword refused) {
            refuse("bad_password");
        } catch (IdpException failed) { // busy, unavailable, or a refusal nobody expects here
            refuse("idp_unavailable");
        }
    }

    private void makeOrganisation(Cognito.Calls calls, String org) {
        int groups = 0;
        for (var role : Role.values()) {
            if (calls.createGroup(Names.group(org, role))) {
                groups++;
            }
        }
        var admin = new Names.Person(env.get("ORG_ADMIN", ""), org).toString();
        boolean created = false;
        boolean ready = false;
        try {
            calls.createUser(admin, env.get("ORG_ADMIN_PASSWORD", ""));
            created = true;
        } catch (Taken exists) { // with a group of this organisation it is complete; without one, a run broke off here
            ready = calls.groupsOf(admin).stream().map(Names::roleGroup)
                    .anyMatch(group -> group.isPresent() && group.get().org().equals(org));
        }
        if (!ready) {
            calls.addToGroup(admin, Names.group(org, Role.ADMIN));
        }
        EventLog.info("organisation_ready", "org", org, "groups_created", groups, "admin_created", created);
    }

    /** Which setting is wrong, by the rule's name; never its value. */
    private String problem() {
        if (!env.isSet("ORG_NAME") || !env.isSet("ORG_ADMIN") || !env.isSet("ORG_ADMIN_PASSWORD")) {
            return "settings_incomplete";
        }
        if (!Names.isOrg(env.get("ORG_NAME", ""))) {
            return "bad_name";
        }
        if (!Names.isLogin(env.get("ORG_ADMIN", ""))) {
            return "bad_admin";
        }
        return Passwords.problem(env.get("ORG_ADMIN_PASSWORD", "")).isPresent() ? "bad_password" : null;
    }

    private void refuse(String reason) {
        EventLog.error("organisation_refused", "reason", reason);
        exitCode = 1;
    }
}
