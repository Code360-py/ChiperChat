package com.example;

import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Pure Java GitHub REST API v3 cloud backend client using HttpsURLConnection.
 * Zero external networking dependencies (Termux-ready).
 *
 * Repository storage layout (all message/media bodies are encrypted on-device before upload):
 *   users/{username}.json                       - Public profile & ECDH P-256 public key
 *   chats/{chatId}/meta.json                    - Room participants & wrapped group keys
 *   chats/{chatId}/messages/{ts}_{msgId}.json   - Immutable encrypted message envelopes
 *   chats/{chatId}/media/{mediaId}.enc          - Encrypted media payloads
 */
public final class GitHubBackendService {

    private static final String API_BASE = "https://api.github.com";
    private static final String API_VERSION = "2022-11-28";
    private static final Pattern SAFE_REPO_SEGMENT = Pattern.compile("^[a-zA-Z0-9._-]{1,100}$");
    private static final Pattern SAFE_PATH_SEGMENT = Pattern.compile("^[a-zA-Z0-9._-]{1,128}$");

    private final LocalStore localStore;
    private volatile int lastRateLimitRemaining = -1;
    private volatile int lastRateLimitTotal = -1;
    private volatile String lastError = "";
    private volatile long lastSyncTimestamp = 0L;

    public static final class RepoFile {
        public final String name;
        public final String path;
        public final String sha;
        public final String type;
        public final long size;

        public RepoFile(String name, String path, String sha, String type, long size) {
            this.name = name;
            this.path = path;
            this.sha = sha;
            this.type = type;
            this.size = size;
        }
    }

    public static final class ListResult {
        public final boolean notModified;
        public final boolean notFound;
        public final String etag;
        public final List<RepoFile> files;

        public ListResult(boolean notModified, boolean notFound, String etag, List<RepoFile> files) {
            this.notModified = notModified;
            this.notFound = notFound;
            this.etag = etag;
            this.files = files;
        }
    }

    public static final class FileContent {
        public final String contentUtf8;
        public final String sha;

        public FileContent(String contentUtf8, String sha) {
            this.contentUtf8 = contentUtf8;
            this.sha = sha;
        }
    }

    public GitHubBackendService(LocalStore localStore) {
        this.localStore = localStore;
    }

    /**
     * Reads GITHUB_TOKEN strictly from BuildConfig (injected from Secrets panel / .env).
     * Never exposed to JavaScript or written to logs.
     */
    private String getToken() {
        String token = BuildConfig.GITHUB_TOKEN;
        if (token == null) return "";
        token = token.trim();
        if (token.isEmpty() || "MY_GITHUB_TOKEN".equals(token)) {
            return "";
        }
        return token;
    }

    public String getOwner() {
        String def = BuildConfig.GITHUB_OWNER;
        if (def == null || "MY_GITHUB_OWNER".equals(def.trim())) {
            def = "";
        }
        return localStore.getRepoOwner(def);
    }

    public String getRepo() {
        String def = BuildConfig.GITHUB_REPO;
        if (def == null || "MY_GITHUB_REPO".equals(def.trim())) {
            def = "";
        }
        return localStore.getRepoName(def);
    }

    public String getBranch() {
        String def = BuildConfig.GITHUB_BRANCH;
        if (def == null || def.trim().isEmpty()) {
            def = "main";
        }
        return localStore.getRepoBranch(def);
    }

    public boolean hasToken() {
        return !getToken().isEmpty();
    }

    public boolean isConfigured() {
        String owner = getOwner();
        String repo = getRepo();
        return hasToken()
                && SAFE_REPO_SEGMENT.matcher(owner).matches()
                && SAFE_REPO_SEGMENT.matcher(repo).matches();
    }

    public JSONObject getStatusSnapshot() {
        JSONObject obj = new JSONObject();
        try {
            obj.put("hasToken", hasToken());
            obj.put("configured", isConfigured());
            obj.put("owner", getOwner());
            obj.put("repo", getRepo());
            obj.put("branch", getBranch());
            obj.put("rateLimitRemaining", lastRateLimitRemaining);
            obj.put("rateLimitTotal", lastRateLimitTotal);
            obj.put("lastSyncTimestamp", lastSyncTimestamp);
            obj.put("lastError", lastError == null ? "" : lastError);
        } catch (Exception ignored) {
        }
        return obj;
    }

    /**
     * Verifies GitHub token and repository permissions via GET /repos/{owner}/{repo}.
     */
    public JSONObject verifyConnection() {
        JSONObject result = new JSONObject();
        try {
            if (!hasToken()) {
                lastError = "GITHUB_TOKEN not set in AI Studio Secrets";
                result.put("ok", false);
                result.put("message", "Add GITHUB_TOKEN in AI Studio Secrets panel (or .env for Termux) to enable GitHub cloud sync.");
                return result;
            }
            String owner = getOwner();
            String repo = getRepo();
            if (!SAFE_REPO_SEGMENT.matcher(owner).matches() || !SAFE_REPO_SEGMENT.matcher(repo).matches()) {
                lastError = "Invalid repository owner or name";
                result.put("ok", false);
                result.put("message", "Configure a valid GitHub repository owner and name.");
                return result;
            }

            String endpoint = API_BASE + "/repos/" + encodeSegment(owner) + "/" + encodeSegment(repo);
            HttpResponse resp = executeRequest("GET", endpoint, null, null);
            if (resp.code == 200) {
                JSONObject repoJson = new JSONObject(resp.body);
                boolean isPrivate = repoJson.optBoolean("private", false);
                String defaultBranch = repoJson.optString("default_branch", getBranch());
                lastError = "";
                lastSyncTimestamp = System.currentTimeMillis();
                result.put("ok", true);
                result.put("fullName", repoJson.optString("full_name", owner + "/" + repo));
                result.put("isPrivate", isPrivate);
                result.put("defaultBranch", defaultBranch);
                result.put("message", "Connected to " + owner + "/" + repo
                        + (isPrivate ? " (Private Repo)" : " (Public Repo)"));
                return result;
            } else {
                String msg = extractGitHubMessage(resp.body, resp.code);
                lastError = msg;
                result.put("ok", false);
                result.put("code", resp.code);
                result.put("message", msg);
                return result;
            }
        } catch (Exception e) {
            lastError = e.getMessage() == null ? "Network error" : e.getMessage();
            try {
                result.put("ok", false);
                result.put("message", "GitHub connection failed: " + lastError);
            } catch (Exception ignored) {
            }
            return result;
        }
    }

    /**
     * Lists files in a repository path using conditional ETag (If-None-Match) to preserve rate limits.
     */
    public ListResult listDirectory(String repoPath, String previousEtag) throws Exception {
        if (!isConfigured()) {
            return new ListResult(false, true, null, new ArrayList<>());
        }
        String safePath = sanitizeRepoPath(repoPath);
        String endpoint = buildContentsUrl(safePath) + "?ref=" + encodeSegment(getBranch());
        HttpResponse resp = executeRequest("GET", endpoint, null, previousEtag);

        if (resp.code == 304) {
            lastSyncTimestamp = System.currentTimeMillis();
            return new ListResult(true, false, previousEtag, new ArrayList<>());
        }
        if (resp.code == 404) {
            lastSyncTimestamp = System.currentTimeMillis();
            return new ListResult(false, true, resp.etag, new ArrayList<>());
        }
        if (resp.code < 200 || resp.code >= 300) {
            lastError = extractGitHubMessage(resp.body, resp.code);
            throw new RuntimeException(lastError);
        }

        List<RepoFile> out = new ArrayList<>();
        String trimmed = resp.body.trim();
        if (trimmed.startsWith("[")) {
            JSONArray arr = new JSONArray(trimmed);
            for (int i = 0; i < arr.length(); i++) {
                JSONObject item = arr.optJSONObject(i);
                if (item != null) {
                    out.add(new RepoFile(
                            item.optString("name", ""),
                            item.optString("path", ""),
                            item.optString("sha", ""),
                            item.optString("type", "file"),
                            item.optLong("size", 0L)
                    ));
                }
            }
        }
        lastError = "";
        lastSyncTimestamp = System.currentTimeMillis();
        return new ListResult(false, false, resp.etag, out);
    }

    /**
     * Fetches and UTF-8 decodes a file from the GitHub Contents API.
     */
    public FileContent getFile(String repoPath) throws Exception {
        if (!isConfigured()) {
            return null;
        }
        String safePath = sanitizeRepoPath(repoPath);
        String endpoint = buildContentsUrl(safePath) + "?ref=" + encodeSegment(getBranch());
        HttpResponse resp = executeRequest("GET", endpoint, null, null);
        if (resp.code == 404) {
            return null;
        }
        if (resp.code < 200 || resp.code >= 300) {
            lastError = extractGitHubMessage(resp.body, resp.code);
            throw new RuntimeException(lastError);
        }
        JSONObject obj = new JSONObject(resp.body);
        String sha = obj.optString("sha", "");
        String contentB64 = obj.optString("content", "").replaceAll("\\s+", "");
        byte[] raw = Base64.decode(contentB64, Base64.DEFAULT);
        lastError = "";
        lastSyncTimestamp = System.currentTimeMillis();
        return new FileContent(new String(raw, StandardCharsets.UTF_8), sha);
    }

    /**
     * Creates or updates a file in the GitHub repository via PUT /repos/{owner}/{repo}/contents/{path}.
     * For mutable files (like user profiles or room meta), automatically resolves current SHA if needed.
     */
    public String putFile(String repoPath, String contentUtf8, String commitMessage, boolean allowUpdate) throws Exception {
        if (!isConfigured()) {
            throw new IllegalStateException("GitHub backend is not configured");
        }
        String safePath = sanitizeRepoPath(repoPath);
        String existingSha = null;
        if (allowUpdate) {
            FileContent existing = getFile(safePath);
            if (existing != null) {
                existingSha = existing.sha;
            }
        }

        JSONObject body = new JSONObject();
        body.put("message", commitMessage);
        body.put("branch", getBranch());
        body.put("content", Base64.encodeToString(
                contentUtf8.getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP));
        if (existingSha != null && !existingSha.isEmpty()) {
            body.put("sha", existingSha);
        }

        String endpoint = buildContentsUrl(safePath);
        HttpResponse resp = executeRequest("PUT", endpoint, body.toString(), null);
        if (resp.code == 409 && allowUpdate) {
            // Retry once with refreshed SHA on concurrent update
            FileContent refreshed = getFile(safePath);
            if (refreshed != null) {
                body.put("sha", refreshed.sha);
                resp = executeRequest("PUT", endpoint, body.toString(), null);
            }
        }

        if (resp.code < 200 || resp.code >= 300) {
            lastError = extractGitHubMessage(resp.body, resp.code);
            throw new RuntimeException(lastError);
        }

        JSONObject respObj = new JSONObject(resp.body);
        JSONObject contentObj = respObj.optJSONObject("content");
        lastError = "";
        lastSyncTimestamp = System.currentTimeMillis();
        return contentObj != null ? contentObj.optString("sha", "") : "";
    }

    private String buildContentsUrl(String safePath) throws Exception {
        String owner = getOwner();
        String repo = getRepo();
        if (!SAFE_REPO_SEGMENT.matcher(owner).matches() || !SAFE_REPO_SEGMENT.matcher(repo).matches()) {
            throw new SecurityException("Invalid GitHub repository coordinates");
        }
        StringBuilder sb = new StringBuilder(API_BASE)
                .append("/repos/")
                .append(encodeSegment(owner))
                .append("/")
                .append(encodeSegment(repo))
                .append("/contents/");
        String[] parts = safePath.split("/");
        for (int i = 0; i < parts.length; i++) {
            if (i > 0) sb.append('/');
            sb.append(encodeSegment(parts[i]));
        }
        return sb.toString();
    }

    private String sanitizeRepoPath(String repoPath) {
        if (repoPath == null || repoPath.trim().isEmpty()) {
            throw new SecurityException("Empty repository path");
        }
        String[] parts = repoPath.split("/");
        StringBuilder sb = new StringBuilder();
        for (String p : parts) {
            if (p.isEmpty() || ".".equals(p) || "..".equals(p) || !SAFE_PATH_SEGMENT.matcher(p).matches()) {
                throw new SecurityException("Unsafe GitHub path segment: " + p);
            }
            if (sb.length() > 0) sb.append('/');
            sb.append(p);
        }
        return sb.toString();
    }

    private String encodeSegment(String value) throws Exception {
        return URLEncoder.encode(value, "UTF-8").replace("+", "%20");
    }

    private static final class HttpResponse {
        final int code;
        final String body;
        final String etag;

        HttpResponse(int code, String body, String etag) {
            this.code = code;
            this.body = body;
            this.etag = etag;
        }
    }

    private HttpResponse executeRequest(String method, String urlString, String jsonBody, String ifNoneMatch) throws Exception {
        URL url = new URL(urlString);
        if (!"https".equalsIgnoreCase(url.getProtocol()) || !"api.github.com".equalsIgnoreCase(url.getHost())) {
            throw new SecurityException("Blocked non-GitHub endpoint");
        }

        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        try {
            conn.setRequestMethod(method);
            conn.setConnectTimeout(12000);
            conn.setReadTimeout(20000);
            conn.setRequestProperty("Accept", "application/vnd.github+json");
            conn.setRequestProperty("X-GitHub-Api-Version", API_VERSION);
            conn.setRequestProperty("User-Agent", "CipherChat-Android-Java/1.0");
            String token = getToken();
            if (!token.isEmpty()) {
                conn.setRequestProperty("Authorization", "Bearer " + token);
            }
            if (ifNoneMatch != null && !ifNoneMatch.isEmpty()) {
                conn.setRequestProperty("If-None-Match", ifNoneMatch);
            }

            if (jsonBody != null) {
                conn.setDoOutput(true);
                conn.setRequestProperty("Content-Type", "application/json; charset=UTF-8");
                byte[] bytes = jsonBody.getBytes(StandardCharsets.UTF_8);
                try (OutputStream os = conn.getOutputStream()) {
                    os.write(bytes);
                    os.flush();
                }
            }

            int code = conn.getResponseCode();
            String remainHeader = conn.getHeaderField("X-RateLimit-Remaining");
            String limitHeader = conn.getHeaderField("X-RateLimit-Limit");
            if (remainHeader != null) {
                try {
                    lastRateLimitRemaining = Integer.parseInt(remainHeader.trim());
                } catch (NumberFormatException ignored) {
                }
            }
            if (limitHeader != null) {
                try {
                    lastRateLimitTotal = Integer.parseInt(limitHeader.trim());
                } catch (NumberFormatException ignored) {
                }
            }
            String etag = conn.getHeaderField("ETag");

            InputStream stream = (code >= 200 && code < 400) ? conn.getInputStream() : conn.getErrorStream();
            String body = "";
            if (stream != null) {
                StringBuilder sb = new StringBuilder();
                try (BufferedReader reader = new BufferedReader(
                        new InputStreamReader(stream, StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        sb.append(line).append('\n');
                    }
                }
                body = sb.toString();
            }
            return new HttpResponse(code, body, etag);
        } finally {
            conn.disconnect();
        }
    }

    private static String extractGitHubMessage(String body, int code) {
        try {
            if (body != null && !body.trim().isEmpty()) {
                JSONObject obj = new JSONObject(body);
                String msg = obj.optString("message", "");
                if (!msg.isEmpty()) {
                    return "GitHub HTTP " + code + ": " + msg;
                }
            }
        } catch (Exception ignored) {
        }
        return "GitHub HTTP " + code;
    }
}
