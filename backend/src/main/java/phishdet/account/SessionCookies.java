package phishdet.account;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Optional;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.web.util.WebUtils;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import phishdet.account.IdpException.IdpUnavailable;
import phishdet.log.EventLog;
import phishdet.web.Requests;

/**
 * The two cookies that hold a browser's sign-in: Cognito's access token and its refresh token, each encrypted with
 * AES-256-GCM. So nobody who has a cookie has a token: a cookie works only through this API, never at Cognito's own
 * public API.
 *
 * <p>The names' prefix {@code __Host-Http-} makes a browser accept the cookies only over https (or on the local
 * address), for this host alone, and never from a page's script. Without Max-Age they end with the browser session.
 */
public final class SessionCookies {

    public static final String ACCESS = "__Host-Http-access";
    public static final String REFRESH = "__Host-Http-refresh";
    /** What every browser keeps is 4,096 bytes with the name and the attributes. */
    static final int MAX_VALUE = 4_000;
    /** Both together, so that the Cookie header leaves room in Tomcat's 8 KB for a request's other headers. */
    static final int MAX_BOTH = 6_000;

    private static final String ATTRIBUTES = "; Secure; HttpOnly; SameSite=Strict";
    private static final int NONCE_BYTES = 12;
    private static final int TAG_BITS = 128;

    private final SecretKeySpec key;
    private final SecureRandom random = new SecureRandom();

    /** {@code cookieKey}: COOKIE_KEY, the same on every instance; StartupGuard has checked its length. */
    public SessionCookies(String cookieKey) {
        try {
            key = new SecretKeySpec(MessageDigest.getInstance("SHA-256").digest(cookieKey.getBytes(StandardCharsets.UTF_8)), "AES");
        } catch (GeneralSecurityException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    public boolean sent(HttpServletRequest request, String name) {
        return WebUtils.getCookie(request, name) != null;
    }

    /** Empty without the cookie, and for a value we didn't write as an access token. */
    public Optional<String> accessToken(HttpServletRequest request) {
        return token(request, ACCESS, ACCESS);
    }

    /** Empty also for the refresh cookie of another sign-in: it opens only with the {@code sid} it was written for. */
    public Optional<String> refreshToken(HttpServletRequest request, String sid) {
        return token(request, REFRESH, REFRESH + sid);
    }

    private Optional<String> token(HttpServletRequest request, String name, String context) {
        var cookie = WebUtils.getCookie(request, name);
        return cookie == null || cookie.getValue().length() > MAX_VALUE ? Optional.empty() : decrypt(context, cookie.getValue());
    }

    /** Both cookies of a new sign-in, or neither: 503 when they are larger than a browser or Tomcat takes. */
    public void set(HttpServletRequest request, HttpServletResponse response, Cognito.Tokens tokens, String sid) {
        var access = encrypt(ACCESS, tokens.access());
        var refresh = encrypt(REFRESH + sid, tokens.refresh());
        checkSizes(request, access, refresh);
        add(response, ACCESS, access, "; Path=/");
        add(response, REFRESH, refresh, "; Path=/");
    }

    /** The access cookie after a refresh; the refresh cookie stays as it is. */
    public void setAccess(HttpServletRequest request, HttpServletResponse response, String accessToken) {
        var access = encrypt(ACCESS, accessToken);
        var refresh = WebUtils.getCookie(request, REFRESH);
        checkSizes(request, access, refresh == null ? "" : refresh.getValue());
        add(response, ACCESS, access, "; Path=/");
    }

    /** Takes both cookies away from the browser. */
    public void clear(HttpServletResponse response) {
        add(response, ACCESS, "", "; Path=/; Max-Age=0");
        add(response, REFRESH, "", "; Path=/; Max-Age=0");
    }

    private static void add(HttpServletResponse response, String name, String value, String scope) {
        response.addHeader("Set-Cookie", name + "=" + value + scope + ATTRIBUTES);
    }

    private static void checkSizes(HttpServletRequest request, String access, String refresh) {
        if (access.length() > MAX_VALUE || refresh.length() > MAX_VALUE || access.length() + refresh.length() > MAX_BOTH) {
            throw unusableToken(Requests.requestId(request));
        }
    }

    /** Cognito gave a token that this app can't use: its own fault or the settings', never the person's. */
    static IdpUnavailable unusableToken(String requestId) {
        EventLog.error("idp_unavailable", "reason", "token_unusable", "request_id", requestId);
        return new IdpUnavailable();
    }

    /**
     * base64url(nonce, ciphertext with its tag). {@code context} is authenticated too: the cookie's name, so the two can't
     * be swapped, and for the refresh cookie also the session's id.
     */
    String encrypt(String context, String token) {
        var nonce = new byte[NONCE_BYTES];
        random.nextBytes(nonce);
        try {
            var sealed = cipher(Cipher.ENCRYPT_MODE, context, nonce).doFinal(token.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(ByteBuffer.allocate(nonce.length + sealed.length).put(nonce).put(sealed).array());
        } catch (GeneralSecurityException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private Optional<String> decrypt(String context, String value) {
        try {
            var bytes = Base64.getUrlDecoder().decode(value);
            if (bytes.length < NONCE_BYTES) {
                return Optional.empty();
            }
            var nonce = java.util.Arrays.copyOf(bytes, NONCE_BYTES);
            return Optional.of(new String(cipher(Cipher.DECRYPT_MODE, context, nonce)
                    .doFinal(bytes, NONCE_BYTES, bytes.length - NONCE_BYTES), StandardCharsets.UTF_8));
        } catch (IllegalArgumentException | GeneralSecurityException notOurs) { // not base64url, another key, changed, swapped
            return Optional.empty();
        }
    }

    private Cipher cipher(int mode, String context, byte[] nonce) throws GeneralSecurityException {
        var cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, key, new GCMParameterSpec(TAG_BITS, nonce));
        cipher.updateAAD(context.getBytes(StandardCharsets.UTF_8));
        return cipher;
    }
}
