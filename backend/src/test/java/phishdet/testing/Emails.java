package phishdet.testing;

import java.nio.charset.StandardCharsets;
import java.util.List;

/** Synthetic emails, as tests/helpers.py make_email builds them, and the "shop" mails of tests/test_webapp.py. */
public final class Emails {

    public static final String SHOP = "shop.example.net";

    private Emails() {
    }

    public static byte[] make(String from, String subject, List<String> auth, String text) {
        var mail = new StringBuilder();
        mail.append("From: ").append(from).append("\r\n");
        mail.append("To: someone@example.org\r\n");
        mail.append("Subject: ").append(subject).append("\r\n");
        for (var result : auth) {
            mail.append("Authentication-Results: ").append(result).append("\r\n");
        }
        mail.append("Content-Type: text/plain; charset=utf-8\r\n\r\n").append(text);
        return mail.toString().getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] plain(String text) {
        return make("Alice <alice@example.com>", "Hello", List.of(), text);
    }

    /**
     * legit: a plain mail from the shop; flag: phishing that passed DMARC for it (a trusted flag); forged: the same
     * phishing without proof.
     */
    public static byte[] shop(String kind, int n) {
        if (kind.equals("legit")) {
            return make("Shop <news" + n + "@" + SHOP + ">", "Order " + n, List.of(), "Hello, order " + n + " has shipped.\n");
        }
        var auth = kind.equals("flag") ? List.of("mx.example.org; spf=pass; dmarc=pass header.from=" + SHOP) : List.<String>of();
        var text = "Dear customer, verify your account within 24 hours or it will be suspended: http://192.0.2." + (10 + n)
                + "/login\n";
        return make("Shop <billing" + n + "@" + SHOP + ">", "Account", auth, text);
    }

    public static byte[] shop(String kind) {
        return shop(kind, 0);
    }
}
