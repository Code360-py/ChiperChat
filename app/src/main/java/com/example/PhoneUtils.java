package com.example;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;

/**
 * Pure Java phone number normalization, privacy-preserving SHA-256 contact matching,
 * and WhatsApp-style CipherChat invite link helpers.
 */
public final class PhoneUtils {

    private static final String INVITE_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    private static final SecureRandom RANDOM = new SecureRandom();

    private PhoneUtils() {
    }

    /**
     * Normalizes user-entered or ContactsContract phone numbers into E.164-like canonical form.
     * Examples: "+1 (555) 010-9988" -> "+15550109988", "0091 98765 43210" -> "+919876543210".
     * Returns empty string if the input has fewer than 7 or more than 15 digits.
     */
    public static String normalizePhone(String raw) {
        if (raw == null) return "";
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) return "";

        boolean hasPlus = trimmed.startsWith("+");
        String digits = trimmed.replaceAll("[^0-9]", "");
        if (!hasPlus && digits.startsWith("00") && digits.length() > 9) {
            digits = digits.substring(2);
            hasPlus = true;
        }
        if (digits.length() < 7 || digits.length() > 15) {
            return "";
        }
        return hasPlus ? ("+" + digits) : digits;
    }

    public static boolean isValidPhone(String raw) {
        return !normalizePhone(raw).isEmpty();
    }

    public static String digitsOnly(String raw) {
        if (raw == null) return "";
        return raw.replaceAll("[^0-9]", "");
    }

    /**
     * Extracts the last 10 digits (or all digits if 7..9) to match local contacts stored
     * without an international country code against E.164 registered accounts.
     */
    public static String matchingSuffix(String raw) {
        String d = digitsOnly(raw);
        if (d.length() < 7) return "";
        return d.length() > 10 ? d.substring(d.length() - 10) : d;
    }

    public static String formatDisplayPhone(String normalized) {
        if (normalized == null || normalized.isEmpty()) return "";
        String digits = digitsOnly(normalized);
        if (digits.length() < 7) return normalized;
        boolean plus = normalized.startsWith("+");
        if (digits.length() == 10) {
            return (plus ? "+" : "") + digits.substring(0, 3) + " "
                    + digits.substring(3, 6) + " " + digits.substring(6);
        }
        if (digits.length() > 10) {
            int ccLen = digits.length() - 10;
            return "+" + digits.substring(0, ccLen) + " "
                    + digits.substring(ccLen, ccLen + 5) + " "
                    + digits.substring(ccLen + 5);
        }
        return normalized;
    }

    public static String hashPhoneCanonical(String raw) {
        String norm = normalizePhone(raw);
        if (norm.isEmpty()) return "";
        String digits = digitsOnly(norm);
        return sha256Hex("CipherChat-Phone-v1|" + digits);
    }

    public static String hashPhoneSuffix(String raw) {
        String suffix = matchingSuffix(raw);
        if (suffix.isEmpty()) return "";
        return sha256Hex("CipherChat-PhoneSuffix-v1|" + suffix);
    }

    public static boolean looksLikePhoneQuery(String query) {
        if (query == null) return false;
        String q = query.trim();
        if (q.isEmpty() || q.startsWith("@")) return false;
        if (!q.matches("^[+0-9()\\-\\s.]{7,24}$")) return false;
        return isValidPhone(q);
    }

    public static String generateInviteCode() {
        StringBuilder sb = new StringBuilder(16);
        for (int i = 0; i < 16; i++) {
            sb.append(INVITE_CHARS.charAt(RANDOM.nextInt(INVITE_CHARS.length())));
        }
        return sb.toString();
    }

    public static String getAppDownloadUrl() {
        String url = BuildConfig.APP_DOWNLOAD_URL;
        if (url == null) return "https://cipherchat.app/download";
        url = url.trim();
        if (!url.startsWith("https://")) {
            return "https://cipherchat.app/download";
        }
        while (url.endsWith("/")) {
            url = url.substring(0, url.length() - 1);
        }
        return url;
    }

    public static String buildPersonalInviteLink(String username) {
        String safeUser = LocalStore.sanitizeId(username);
        return "cipherchat://invite?u=" + safeUser;
    }

    public static String buildPersonalDownloadInviteUrl(String username) {
        String safeUser = LocalStore.sanitizeId(username);
        String base = getAppDownloadUrl();
        String sep = base.contains("?") ? "&" : "?";
        return base + sep + "u=" + safeUser;
    }

    public static String buildPersonalInviteMessage(String displayName, String username) {
        String name = (displayName == null || displayName.trim().isEmpty()) ? username : displayName.trim();
        String appLink = buildPersonalInviteLink(username);
        String downloadUrl = buildPersonalDownloadInviteUrl(username);
        return "Chat with " + name + " on CipherChat.\n"
                + "Download App: " + downloadUrl + "\n"
                + "Open in App: " + appLink;
    }

    public static String buildGroupInviteLink(String chatId, String inviteCode, String inviterUsername) {
        String safeChat = LocalStore.sanitizeId(chatId);
        String safeCode = sanitizeInviteCode(inviteCode);
        String safeInviter = LocalStore.sanitizeId(inviterUsername);
        return "cipherchat://group?id=" + safeChat + "&code=" + safeCode + "&by=" + safeInviter;
    }

    public static String buildGroupDownloadInviteUrl(String chatId, String inviteCode) {
        String safeChat = LocalStore.sanitizeId(chatId);
        String safeCode = sanitizeInviteCode(inviteCode);
        String base = getAppDownloadUrl();
        String sep = base.contains("?") ? "&" : "?";
        return base + sep + "group=" + safeChat + "&code=" + safeCode;
    }

    public static String buildGroupInviteMessage(String groupTitle, String chatId, String inviteCode, String inviterUsername) {
        String title = (groupTitle == null || groupTitle.trim().isEmpty()) ? "Group" : groupTitle.trim();
        String appLink = buildGroupInviteLink(chatId, inviteCode, inviterUsername);
        String downloadUrl = buildGroupDownloadInviteUrl(chatId, inviteCode);
        return "Join \"" + title + "\" on CipherChat.\n"
                + "Download App: " + downloadUrl + "\n"
                + "Open Group: " + appLink;
    }

    public static String sanitizeInviteCode(String raw) {
        if (raw == null) return "";
        String cleaned = raw.trim().replaceAll("[^a-zA-Z0-9]", "");
        return cleaned.length() > 32 ? cleaned.substring(0, 32) : cleaned;
    }

    private static String sha256Hex(String value) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }
}
