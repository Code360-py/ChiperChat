package com.example;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Iterator;
import java.util.regex.Pattern;

/**
 * Pure Java persistent local store for multi-user authentication sessions,
 * approval status tracking, non-secret GitHub repo settings, cached chats,
 * decrypted messages, room keys, ETags, and media blobs.
 */
public final class LocalStore {

    private static final String PREFS_NAME = "cipherchat_store_v1";
    private static final String KEY_ACTIVE_USER = "active_session_username";
    private static final String KEY_REPO_OWNER = "repo_owner";
    private static final String KEY_REPO_NAME = "repo_name";
    private static final String KEY_REPO_BRANCH = "repo_branch";
    private static final String KEY_THEME = "ui_theme";
    private static final String KEY_CHATS = "chats_map_json";
    private static final String KEY_USERS = "discovered_users_json";
    private static final String KEY_ETAGS = "github_etags_json";
    private static final String KEY_ROOM_KEYS = "room_keys_b64_json";
    private static final String KEY_PENDING_INVITE = "pending_invite_uri";

    public static final Pattern SAFE_ID_PATTERN = Pattern.compile("^[a-zA-Z0-9_-]{1,64}$");

    private final SharedPreferences prefs;
    private final File cacheRootDir;
    private final File messagesDir;
    private final File mediaDir;

    public LocalStore(Context context) {
        Context appCtx = context.getApplicationContext();
        this.prefs = appCtx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        this.cacheRootDir = new File(appCtx.getFilesDir(), "cipherchat_cache");
        this.messagesDir = new File(cacheRootDir, "messages");
        this.mediaDir = new File(cacheRootDir, "media");
        if (!messagesDir.exists()) {
            messagesDir.mkdirs();
        }
        if (!mediaDir.exists()) {
            mediaDir.mkdirs();
        }
    }

    public static String sanitizeId(String raw) {
        if (raw == null) {
            return "";
        }
        String cleaned = raw.trim().toLowerCase().replaceAll("[^a-z0-9_-]", "");
        if (cleaned.length() > 48) {
            cleaned = cleaned.substring(0, 48);
        }
        return cleaned;
    }

    public static boolean isValidId(String id) {
        return id != null && SAFE_ID_PATTERN.matcher(id).matches();
    }

    // --- Active Auth Session ---

    public synchronized String getActiveUsername() {
        String u = prefs.getString(KEY_ACTIVE_USER, "");
        return (u != null && isValidId(u)) ? u : null;
    }

    public synchronized void setActiveUsername(String username) {
        if (username == null || !isValidId(username)) {
            prefs.edit().remove(KEY_ACTIVE_USER).apply();
        } else {
            prefs.edit().putString(KEY_ACTIVE_USER, username).apply();
        }
    }

    public synchronized void clearActiveSession() {
        prefs.edit().remove(KEY_ACTIVE_USER).apply();
    }

    public synchronized JSONObject getProfile() {
        String activeUser = getActiveUsername();
        if (activeUser == null) {
            return null;
        }
        return getUsersMap().optJSONObject(activeUser);
    }

    public synchronized boolean hasAnyRegisteredUsers() {
        return getUsersMap().length() > 0;
    }

    public synchronized boolean hasAnyAdminUser() {
        JSONObject users = getUsersMap();
        Iterator<String> keys = users.keys();
        while (keys.hasNext()) {
            JSONObject u = users.optJSONObject(keys.next());
            if (u != null && "admin".equals(u.optString("role", ""))) {
                return true;
            }
        }
        return false;
    }

    // --- Non-secret Repository Coordinates ---

    public synchronized String getRepoOwner(String defaultOwner) {
        String saved = prefs.getString(KEY_REPO_OWNER, null);
        return (saved != null && !saved.trim().isEmpty()) ? saved.trim() : defaultOwner;
    }

    public synchronized String getRepoName(String defaultRepo) {
        String saved = prefs.getString(KEY_REPO_NAME, null);
        return (saved != null && !saved.trim().isEmpty()) ? saved.trim() : defaultRepo;
    }

    public synchronized String getRepoBranch(String defaultBranch) {
        String saved = prefs.getString(KEY_REPO_BRANCH, null);
        return (saved != null && !saved.trim().isEmpty()) ? saved.trim() : defaultBranch;
    }

    public synchronized void saveRepoSettings(String owner, String repo, String branch) {
        prefs.edit()
                .putString(KEY_REPO_OWNER, owner == null ? "" : owner.trim())
                .putString(KEY_REPO_NAME, repo == null ? "" : repo.trim())
                .putString(KEY_REPO_BRANCH, (branch == null || branch.trim().isEmpty()) ? "main" : branch.trim())
                .apply();
    }

    public synchronized String getThemeMode() {
        return prefs.getString(KEY_THEME, "oled");
    }

    public synchronized void setThemeMode(String mode) {
        String safeMode = "light".equals(mode) ? "light" : "oled";
        prefs.edit().putString(KEY_THEME, safeMode).apply();
    }

    // --- Registered / Discovered Users ---

    public synchronized JSONObject getUsersMap() {
        String raw = prefs.getString(KEY_USERS, "{}");
        try {
            return new JSONObject(raw);
        } catch (Exception e) {
            return new JSONObject();
        }
    }

    public synchronized void saveUsersMap(JSONObject usersMap) {
        prefs.edit().putString(KEY_USERS, usersMap.toString()).apply();
    }

    public synchronized JSONObject getUser(String username) {
        if (!isValidId(username)) return null;
        return getUsersMap().optJSONObject(username);
    }

    public synchronized void upsertUser(String username, JSONObject userObj) {
        if (!isValidId(username) || userObj == null) return;
        try {
            JSONObject map = getUsersMap();
            map.put(username, userObj);
            saveUsersMap(map);
        } catch (Exception ignored) {
        }
    }

    public synchronized JSONObject findUserByPhone(String rawPhone) {
        String fullHash = PhoneUtils.hashPhoneCanonical(rawPhone);
        String suffixHash = PhoneUtils.hashPhoneSuffix(rawPhone);
        if (fullHash.isEmpty() && suffixHash.isEmpty()) return null;

        JSONObject map = getUsersMap();
        JSONObject suffixMatch = null;
        Iterator<String> keys = map.keys();
        while (keys.hasNext()) {
            JSONObject u = map.optJSONObject(keys.next());
            if (u == null) continue;
            String uFull = u.optString("phoneHash", "");
            if (!fullHash.isEmpty() && fullHash.equals(uFull)) {
                return u;
            }
            String uSuffix = u.optString("phoneSuffixHash", "");
            if (suffixMatch == null && !suffixHash.isEmpty() && suffixHash.equals(uSuffix)) {
                suffixMatch = u;
            }
        }
        return suffixMatch;
    }

    public synchronized void savePendingInviteUri(String uri) {
        if (uri == null || uri.trim().isEmpty()) {
            prefs.edit().remove(KEY_PENDING_INVITE).apply();
        } else {
            prefs.edit().putString(KEY_PENDING_INVITE, uri.trim()).apply();
        }
    }

    public synchronized String consumePendingInviteUri() {
        String v = prefs.getString(KEY_PENDING_INVITE, "");
        if (v != null && !v.isEmpty()) {
            prefs.edit().remove(KEY_PENDING_INVITE).apply();
            return v;
        }
        return null;
    }

    // --- Chats Metadata ---

    public synchronized JSONObject getChatsMap() {
        String raw = prefs.getString(KEY_CHATS, "{}");
        try {
            return new JSONObject(raw);
        } catch (Exception e) {
            return new JSONObject();
        }
    }

    public synchronized void saveChatsMap(JSONObject chatsMap) {
        prefs.edit().putString(KEY_CHATS, chatsMap.toString()).apply();
    }

    public synchronized void upsertChat(String chatId, JSONObject chatObj) {
        if (!isValidId(chatId)) return;
        try {
            JSONObject map = getChatsMap();
            map.put(chatId, chatObj);
            saveChatsMap(map);
        } catch (Exception ignored) {
        }
    }

    public synchronized JSONObject getChat(String chatId) {
        if (!isValidId(chatId)) return null;
        return getChatsMap().optJSONObject(chatId);
    }

    public synchronized void deleteChat(String chatId) {
        if (!isValidId(chatId)) return;
        JSONObject map = getChatsMap();
        map.remove(chatId);
        saveChatsMap(map);
        clearMessages(chatId);
    }

    public synchronized void clearMessages(String chatId) {
        if (!isValidId(chatId)) return;
        try {
            File file = resolveSafeChild(messagesDir, chatId + ".json");
            if (file.exists()) {
                file.delete();
            }
        } catch (Exception ignored) {
        }
    }

    // --- Room Keys ---

    public synchronized byte[] getRoomKey(String chatId) {
        if (!isValidId(chatId)) return null;
        try {
            JSONObject map = new JSONObject(prefs.getString(KEY_ROOM_KEYS, "{}"));
            String b64 = map.optString(chatId, "");
            if (b64.isEmpty()) return null;
            return Base64.decode(b64, Base64.NO_WRAP);
        } catch (Exception e) {
            return null;
        }
    }

    public synchronized void saveRoomKey(String chatId, byte[] keyBytes) {
        if (!isValidId(chatId) || keyBytes == null) return;
        try {
            JSONObject map = new JSONObject(prefs.getString(KEY_ROOM_KEYS, "{}"));
            map.put(chatId, Base64.encodeToString(keyBytes, Base64.NO_WRAP));
            prefs.edit().putString(KEY_ROOM_KEYS, map.toString()).apply();
        } catch (Exception ignored) {
        }
    }

    // --- ETags ---

    public synchronized String getEtag(String pathKey) {
        try {
            JSONObject map = new JSONObject(prefs.getString(KEY_ETAGS, "{}"));
            String v = map.optString(pathKey, "");
            return v.isEmpty() ? null : v;
        } catch (Exception e) {
            return null;
        }
    }

    public synchronized void saveEtag(String pathKey, String etag) {
        if (pathKey == null || etag == null || etag.isEmpty()) return;
        try {
            JSONObject map = new JSONObject(prefs.getString(KEY_ETAGS, "{}"));
            map.put(pathKey, etag);
            prefs.edit().putString(KEY_ETAGS, map.toString()).apply();
        } catch (Exception ignored) {
        }
    }

    public synchronized void clearEtags() {
        prefs.edit().putString(KEY_ETAGS, "{}").apply();
    }

    // --- Messages per chat (strictly confined file paths) ---

    public synchronized JSONArray getMessages(String chatId) {
        if (!isValidId(chatId)) {
            return new JSONArray();
        }
        try {
            File file = resolveSafeChild(messagesDir, chatId + ".json");
            if (!file.exists()) {
                return new JSONArray();
            }
            String text = readFileUtf8(file);
            return new JSONArray(text);
        } catch (Exception e) {
            return new JSONArray();
        }
    }

    public synchronized void saveMessages(String chatId, JSONArray messages) {
        if (!isValidId(chatId) || messages == null) {
            return;
        }
        try {
            File file = resolveSafeChild(messagesDir, chatId + ".json");
            writeFileUtf8(file, messages.toString());
        } catch (Exception ignored) {
        }
    }

    public synchronized boolean upsertMessage(String chatId, JSONObject message) {
        if (!isValidId(chatId) || message == null) return false;
        String msgId = message.optString("id", "");
        if (msgId.isEmpty()) return false;

        JSONArray arr = getMessages(chatId);
        boolean found = false;
        for (int i = 0; i < arr.length(); i++) {
            JSONObject existing = arr.optJSONObject(i);
            if (existing != null && msgId.equals(existing.optString("id", ""))) {
                try {
                    arr.put(i, message);
                } catch (Exception ignored) {
                }
                found = true;
                break;
            }
        }
        if (!found) {
            arr.put(message);
        }
        saveMessages(chatId, arr);
        return !found;
    }

    // --- Media cache ---

    public synchronized void saveMediaCache(String mediaId, JSONObject mediaPayload) {
        if (!isValidId(mediaId) || mediaPayload == null) return;
        try {
            File file = resolveSafeChild(mediaDir, mediaId + ".json");
            writeFileUtf8(file, mediaPayload.toString());
        } catch (Exception ignored) {
        }
    }

    public synchronized JSONObject getMediaCache(String mediaId) {
        if (!isValidId(mediaId)) return null;
        try {
            File file = resolveSafeChild(mediaDir, mediaId + ".json");
            if (!file.exists()) return null;
            return new JSONObject(readFileUtf8(file));
        } catch (Exception e) {
            return null;
        }
    }

    private File resolveSafeChild(File baseDir, String filename) throws IOException {
        File canonicalBase = baseDir.getCanonicalFile();
        File target = new File(canonicalBase, filename).getCanonicalFile();
        String basePath = canonicalBase.getPath();
        if (!basePath.endsWith(File.separator)) {
            basePath = basePath + File.separator;
        }
        if (!target.getPath().startsWith(basePath)) {
            throw new SecurityException("Blocked path traversal attempt");
        }
        return target;
    }

    private static String readFileUtf8(File file) throws IOException {
        try (FileInputStream fis = new FileInputStream(file);
             ByteArrayOutputStream bos = new ByteArrayOutputStream()) {
            byte[] buf = new byte[4096];
            int n;
            while ((n = fis.read(buf)) != -1) {
                bos.write(buf, 0, n);
            }
            return new String(bos.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    private static void writeFileUtf8(File file, String content) throws IOException {
        try (FileOutputStream fos = new FileOutputStream(file)) {
            fos.write(content.getBytes(StandardCharsets.UTF_8));
            fos.flush();
        }
    }
}
