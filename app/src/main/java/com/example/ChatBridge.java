package com.example;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.net.Uri;
import android.util.Base64;
import android.webkit.JavascriptInterface;

import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/**
 * Pure Java @JavascriptInterface bridge connecting the WebView UI to:
 *  - PBKDF2-SHA256 User Signup/Login + Admin New-User Approval Gate
 *  - CryptoEngine (per-account ECDH P-256 + HKDF-SHA256 + AES-256-GCM)
 *  - GitHubBackendService (REST API v3 with ETag real-time polling)
 *  - Native Android Photo Picker, Document Picker, and Voice Recorder
 */
public final class ChatBridge {

    public interface HostCallbacks {
        void dispatchToJs(String eventName, String jsonPayload);
        void requestPickImage(String chatId);
        void requestPickDocument(String chatId);
        void requestStartVoiceRecording(String chatId);
        void requestStopVoiceRecording(boolean send);
        void onThemeChanged(String themeMode);
        void requestSyncContacts();
        void requestShareText(String title, String text);
        void requestSmsInvite(String phoneNumber, String message);
        void requestCameraForQr();
        void requestPickQrImage();
    }

    private final Context context;
    private final CryptoEngine crypto;
    private final LocalStore store;
    private final GitHubBackendService github;
    private final HostCallbacks host;

    private final ExecutorService ioExecutor = Executors.newFixedThreadPool(3);
    private final ScheduledExecutorService poller = Executors.newSingleThreadScheduledExecutor();
    private ScheduledFuture<?> pollTask;

    private volatile String activeChatId = null;
    private volatile int pollTick = 0;
    private volatile boolean isSyncing = false;

    public ChatBridge(Context context, CryptoEngine crypto, LocalStore store,
                      GitHubBackendService github, HostCallbacks host) {
        this.context = context.getApplicationContext();
        this.crypto = crypto;
        this.store = store;
        this.github = github;
        this.host = host;

        String activeUser = store.getActiveUsername();
        if (activeUser != null) {
            crypto.setActiveAccount(activeUser);
        }
    }

    public void startPolling() {
        stopPolling();
        pollTask = poller.scheduleWithFixedDelay(() -> {
            if (!github.isConfigured() || isSyncing) {
                return;
            }
            JSONObject me = store.getProfile();
            if (me == null) {
                return;
            }
            pollTick++;
            try {
                isSyncing = true;
                String status = me.optString("status", "pending");
                if (!"approved".equals(status)) {
                    // Auto-check approval status from GitHub every tick for pending users
                    refreshSelfApprovalFromGitHub(false);
                    return;
                }
                String current = activeChatId;
                if (current != null && LocalStore.isValidId(current)) {
                    syncChatMessagesInternal(current, false);
                }
                if (pollTick % 3 == 1) {
                    syncUsersAndChatsInternal(false);
                }
            } catch (Exception ignored) {
            } finally {
                isSyncing = false;
            }
        }, 2, 3, TimeUnit.SECONDS);
    }

    public void stopPolling() {
        if (pollTask != null) {
            pollTask.cancel(false);
            pollTask = null;
        }
    }

    public void shutdown() {
        stopPolling();
        poller.shutdownNow();
        ioExecutor.shutdownNow();
    }

    // ==================== BOOTSTRAP & AUTH ====================

    @JavascriptInterface
    public String getBootstrapState() {
        JSONObject root = new JSONObject();
        try {
            String activeUser = store.getActiveUsername();
            if (activeUser != null) {
                crypto.setActiveAccount(activeUser);
            }
            JSONObject profile = store.getProfile();
            boolean approved = isProfileApproved(profile);
            if (approved) {
                crypto.getOrCreateIdentityKeyPair();
                ensureVaultChatExists(profile);
            }

            root.put("profile", profile != null ? stripPasswordFields(profile) : JSONObject.NULL);
            root.put("hasAnyAdmin", store.hasAnyAdminUser());
            root.put("publicKey", profile != null ? crypto.getPublicKeyBase64() : "");
            root.put("shortKeyId", profile != null ? crypto.getShortKeyId() : "");
            root.put("github", github.getStatusSnapshot());
            root.put("theme", store.getThemeMode());
            root.put("chats", approved ? buildSortedChatsArray(activeUser) : new JSONArray());
            root.put("users", approved ? buildPublicUsersArray() : new JSONArray());
        } catch (Exception e) {
            try {
                root.put("error", e.getMessage());
            } catch (Exception ignored) {
            }
        }
        return root.toString();
    }

    @JavascriptInterface
    public void signup(String rawUsername, String displayName, String password,
                       String rawPhone, String avatarColor) {
        ioExecutor.execute(() -> {
            try {
                String username = LocalStore.sanitizeId(rawUsername);
                if (username.length() < 3) {
                    emitToast("Username must be at least 3 letters or numbers.", "error");
                    return;
                }
                String phoneNorm = PhoneUtils.normalizePhone(rawPhone);
                if (phoneNorm.isEmpty()) {
                    emitToast("Enter a valid phone number (with country code).", "error");
                    return;
                }
                if (password == null || password.length() < 8) {
                    emitToast("Password must be at least 8 characters long.", "error");
                    return;
                }

                // Sync remote directory first if GitHub is configured to prevent duplicates & detect admin
                if (github.isConfigured()) {
                    try {
                        syncUsersOnlyInternal(true);
                    } catch (Exception ignored) {
                    }
                }

                if (store.getUser(username) != null) {
                    emitToast("Handle @" + username + " is already taken. Sign in instead.", "warning");
                    return;
                }
                if (store.findUserByPhone(phoneNorm) != null) {
                    emitToast("Phone number is already registered. Sign in instead.", "warning");
                    return;
                }

                String safeName = (displayName == null || displayName.trim().isEmpty())
                        ? username : displayName.trim();
                if (safeName.length() > 40) safeName = safeName.substring(0, 40);
                String safeColor = (avatarColor != null && avatarColor.matches("^#[0-9a-fA-F]{6}$"))
                        ? avatarColor : pickDeterministicAvatarColor(username);

                // Generate dedicated ECDH P-256 identity keypair for this account
                crypto.setActiveAccount(username);
                String pubKey = crypto.getPublicKeyBase64();
                String shortId = crypto.getShortKeyId();
                CryptoEngine.PasswordHash pwHash = crypto.hashPassword(password);

                // First account in workspace becomes Admin (approved); all subsequent users await approval
                boolean isFirstAdmin = !store.hasAnyAdminUser();
                String role = isFirstAdmin ? "admin" : "member";
                String status = isFirstAdmin ? "approved" : "pending";
                long now = System.currentTimeMillis();

                JSONObject record = new JSONObject();
                record.put("username", username);
                record.put("displayName", safeName);
                record.put("phone", phoneNorm);
                record.put("phoneDisplay", PhoneUtils.formatDisplayPhone(phoneNorm));
                record.put("phoneHash", PhoneUtils.hashPhoneCanonical(phoneNorm));
                record.put("phoneSuffixHash", PhoneUtils.hashPhoneSuffix(phoneNorm));
                record.put("bio", "");
                record.put("avatarColor", safeColor);
                record.put("publicKey", pubKey);
                record.put("shortKeyId", shortId);
                record.put("role", role);
                record.put("status", status);
                record.put("passwordSalt", pwHash.saltB64);
                record.put("passwordHash", pwHash.hashB64);
                record.put("passwordIter", pwHash.iterations);
                record.put("createdAt", now);
                record.put("updatedAt", now);

                store.upsertUser(username, record);
                store.setActiveUsername(username);
                if (isFirstAdmin) {
                    ensureVaultChatExists(record);
                }

                if (github.isConfigured()) {
                    try {
                        github.putFile("users/" + username + ".json",
                                record.toString(2),
                                "Register " + role + " @" + username + " (" + status + ")",
                                true);
                    } catch (Exception ex) {
                        emitToast("Account saved locally.", "warning");
                    }
                    emitGitHubStatus();
                }

                emitAuthStateSnapshot();
                if (isFirstAdmin) {
                    emitToast("Workspace Admin account created.", "success");
                    processPendingInviteIfReady();
                } else {
                    emitToast("Account created. Waiting for Admin approval.", "info");
                }
            } catch (Exception e) {
                emitToast("Signup failed: " + e.getMessage(), "error");
            }
        });
    }

    @JavascriptInterface
    public void login(String rawIdentifier, String password) {
        ioExecutor.execute(() -> {
            try {
                String trimmed = rawIdentifier == null ? "" : rawIdentifier.trim();
                if (trimmed.isEmpty() || password == null || password.isEmpty()) {
                    emitToast("Enter your phone or username and password.", "warning");
                    return;
                }

                JSONObject record = null;
                boolean byPhone = PhoneUtils.looksLikePhoneQuery(trimmed);

                if (byPhone) {
                    if (github.isConfigured()) {
                        try {
                            syncUsersOnlyInternal(true);
                        } catch (Exception ignored) {
                        }
                    }
                    record = store.findUserByPhone(trimmed);
                } else {
                    String username = LocalStore.sanitizeId(trimmed);
                    if (github.isConfigured() && !username.isEmpty()) {
                        try {
                            GitHubBackendService.FileContent fc = github.getFile("users/" + username + ".json");
                            if (fc != null) {
                                record = new JSONObject(fc.contentUtf8);
                                record.put("_sha", fc.sha);
                                store.upsertUser(username, record);
                            }
                        } catch (Exception ignored) {
                        }
                    }
                    if (record == null && !username.isEmpty()) {
                        record = store.getUser(username);
                    }
                }

                if (record == null) {
                    emitToast("Invalid credentials.", "error");
                    return;
                }

                String username = record.optString("username", "");
                String salt = record.optString("passwordSalt", "");
                String hash = record.optString("passwordHash", "");
                int iters = record.optInt("passwordIter", 120000);

                if (username.isEmpty() || !crypto.verifyPassword(password, salt, hash, iters)) {
                    emitToast("Invalid credentials.", "error");
                    return;
                }

                crypto.setActiveAccount(username);
                store.setActiveUsername(username);
                activeChatId = null;

                String status = record.optString("status", "pending");
                if ("approved".equals(status)) {
                    ensureVaultChatExists(record);
                    emitAuthStateSnapshot();
                    if (github.isConfigured()) {
                        syncUsersAndChatsInternal(true);
                    }
                    emitToast("Welcome back, " + record.optString("displayName", username) + ".", "success");
                    processPendingInviteIfReady();
                } else if ("pending".equals(status)) {
                    emitAuthStateSnapshot();
                    emitToast("Account pending Admin approval.", "info");
                } else {
                    emitAuthStateSnapshot();
                    emitToast("Access request was declined.", "error");
                }
            } catch (Exception e) {
                emitToast("Login failed: " + e.getMessage(), "error");
            }
        });
    }

    @JavascriptInterface
    public void logout() {
        ioExecutor.execute(() -> {
            activeChatId = null;
            store.clearActiveSession();
            emitAuthStateSnapshot();
            emitToast("Signed out securely.", "info");
        });
    }

    @JavascriptInterface
    public void checkApprovalStatus() {
        ioExecutor.execute(() -> {
            if (github.isConfigured()) {
                refreshSelfApprovalFromGitHub(true);
            } else {
                JSONObject me = store.getProfile();
                emitAuthStateSnapshot();
                if (me != null && "approved".equals(me.optString("status", ""))) {
                    emitToast("Account approved! Welcome to CipherChat.", "success");
                } else {
                    emitToast("Still awaiting Admin approval.", "info");
                }
            }
        });
    }

    @JavascriptInterface
    public void approveUser(String rawTargetUsername) {
        updateMemberStatusInternal(rawTargetUsername, "approved");
    }

    @JavascriptInterface
    public void rejectUser(String rawTargetUsername) {
        updateMemberStatusInternal(rawTargetUsername, "rejected");
    }

    private void updateMemberStatusInternal(String rawTargetUsername, String newStatus) {
        ioExecutor.execute(() -> {
            try {
                if (!isApprovedAdmin()) {
                    emitToast("Admin privileges required.", "error");
                    return;
                }
                JSONObject me = store.getProfile();
                String adminUser = me.optString("username", "");
                String targetUser = LocalStore.sanitizeId(rawTargetUsername);
                if (targetUser.isEmpty() || targetUser.equals(adminUser)) {
                    emitToast("Cannot modify your own approval status.", "warning");
                    return;
                }

                JSONObject target = store.getUser(targetUser);
                if (target == null && github.isConfigured()) {
                    GitHubBackendService.FileContent fc = github.getFile("users/" + targetUser + ".json");
                    if (fc != null) {
                        target = new JSONObject(fc.contentUtf8);
                    }
                }
                if (target == null) {
                    emitToast("User @" + targetUser + " not found.", "error");
                    return;
                }

                target.put("status", newStatus);
                target.put("reviewedBy", adminUser);
                target.put("reviewedAt", System.currentTimeMillis());
                target.put("updatedAt", System.currentTimeMillis());
                store.upsertUser(targetUser, target);

                if (github.isConfigured()) {
                    try {
                        github.putFile("users/" + targetUser + ".json",
                                target.toString(2),
                                "Admin @" + adminUser + " set @" + targetUser + " to " + newStatus,
                                true);
                    } catch (Exception ex) {
                        emitToast("Updated locally.", "warning");
                    }
                    emitGitHubStatus();
                }

                emitUsersList();
                String verb = "approved".equals(newStatus) ? "approved" : "declined";
                emitToast("@" + targetUser + " has been " + verb + ".", "approved".equals(newStatus) ? "success" : "warning");
            } catch (Exception e) {
                emitToast("Action failed: " + e.getMessage(), "error");
            }
        });
    }

    @JavascriptInterface
    public void updateProfile(String displayName, String rawPhone) {
        ioExecutor.execute(() -> {
            try {
                if (!requireApprovedSession()) return;
                JSONObject profile = store.getProfile();
                String username = profile.optString("username", "");

                String safeName = (displayName == null || displayName.trim().isEmpty())
                        ? profile.optString("displayName", username) : displayName.trim();
                if (safeName.length() > 40) safeName = safeName.substring(0, 40);

                if (rawPhone != null && !rawPhone.trim().isEmpty()) {
                    String phoneNorm = PhoneUtils.normalizePhone(rawPhone);
                    if (phoneNorm.isEmpty()) {
                        emitToast("Invalid phone number format.", "warning");
                        return;
                    }
                    JSONObject existingOwner = store.findUserByPhone(phoneNorm);
                    if (existingOwner != null && !username.equals(existingOwner.optString("username", ""))) {
                        emitToast("Phone number already in use.", "warning");
                        return;
                    }
                    profile.put("phone", phoneNorm);
                    profile.put("phoneDisplay", PhoneUtils.formatDisplayPhone(phoneNorm));
                    profile.put("phoneHash", PhoneUtils.hashPhoneCanonical(phoneNorm));
                    profile.put("phoneSuffixHash", PhoneUtils.hashPhoneSuffix(phoneNorm));
                }

                profile.put("displayName", safeName);
                profile.put("updatedAt", System.currentTimeMillis());
                store.upsertUser(username, profile);

                if (github.isConfigured()) {
                    try {
                        github.putFile("users/" + username + ".json",
                                profile.toString(2),
                                "Update profile @" + username,
                                true);
                    } catch (Exception ignored) {
                    }
                    emitGitHubStatus();
                }

                emitEvent("profileUpdated", stripPasswordFields(profile));
                emitUsersList();
                emitToast("Profile updated.", "success");
            } catch (Exception e) {
                emitToast("Could not update profile: " + e.getMessage(), "error");
            }
        });
    }

    // ==================== SETTINGS & CLOUD ====================

    @JavascriptInterface
    public void setThemeMode(String mode) {
        String safe = "light".equals(mode) ? "light" : "oled";
        store.setThemeMode(safe);
        host.onThemeChanged(safe);
    }

    @JavascriptInterface
    public void refreshCloudNow() {
        ioExecutor.execute(() -> {
            if (!requireApprovedSession()) return;
            if (!github.isConfigured()) {
                emitGitHubStatus();
                emitUsersList();
                emitToast("Up to date.", "info");
                return;
            }
            try {
                syncUsersAndChatsInternal(true);
                if (activeChatId != null) {
                    syncChatMessagesInternal(activeChatId, true);
                }
                emitGitHubStatus();
                emitToast("Synced.", "success");
            } catch (Exception e) {
                emitGitHubStatus();
                emitToast("Could not sync right now.", "error");
            }
        });
    }

    // ==================== CHATS & MESSAGING (APPROVED ONLY) ====================

    @JavascriptInterface
    public void setActiveChat(String chatId) {
        if (chatId == null || chatId.isEmpty()) {
            this.activeChatId = null;
            return;
        }
        if (!LocalStore.isValidId(chatId) || !isProfileApproved(store.getProfile())) return;
        this.activeChatId = chatId;

        ioExecutor.execute(() -> {
            try {
                JSONObject chat = store.getChat(chatId);
                if (chat != null) {
                    chat.put("unreadCount", 0);
                    store.upsertChat(chatId, chat);
                    emitChatsList();
                }
                emitChatMessages(chatId);
                if (github.isConfigured()) {
                    syncChatMessagesInternal(chatId, true);
                }
            } catch (Exception ignored) {
            }
        });
    }

    @JavascriptInterface
    public void createDirectChat(String rawPeerIdentifier) {
        ioExecutor.execute(() -> {
            try {
                if (!requireApprovedSession()) return;
                JSONObject me = store.getProfile();
                String myUser = me.optString("username", "");
                String trimmed = rawPeerIdentifier == null ? "" : rawPeerIdentifier.trim();
                if (trimmed.isEmpty()) {
                    emitToast("Enter a phone number or username.", "warning");
                    return;
                }

                JSONObject peerObj = resolveUserByIdentifier(trimmed);
                if (peerObj == null || peerObj.optString("publicKey", "").isEmpty()) {
                    emitToast("User not found.", "error");
                    return;
                }
                String peerUser = peerObj.optString("username", "");
                if (peerUser.isEmpty()) {
                    emitToast("Select another approved user.", "warning");
                    return;
                }
                if (peerUser.equals(myUser)) {
                    emitToast("That's your own contact.", "info");
                    return;
                }
                if (!"approved".equals(peerObj.optString("status", ""))) {
                    emitToast("@" + peerUser + " is not approved yet.", "warning");
                    return;
                }

                String[] pair = new String[]{myUser, peerUser};
                Arrays.sort(pair);
                String chatId = "dm_" + pair[0] + "__" + pair[1];

                JSONObject chat = store.getChat(chatId);
                if (chat == null) {
                    chat = new JSONObject();
                    chat.put("id", chatId);
                    chat.put("type", "direct");
                    chat.put("title", peerObj.optString("displayName", peerUser));
                    chat.put("peerUsername", peerUser);
                    chat.put("peerPhone", peerObj.optString("phoneDisplay", ""));
                    chat.put("peerPublicKey", peerObj.optString("publicKey", ""));
                    chat.put("avatarColor", peerObj.optString("avatarColor", "#008069"));
                    chat.put("bio", "");
                    JSONArray members = new JSONArray();
                    members.put(pair[0]);
                    members.put(pair[1]);
                    chat.put("members", members);
                    chat.put("lastMessage", "");
                    chat.put("lastTimestamp", System.currentTimeMillis());
                    chat.put("unreadCount", 0);
                    chat.put("pinned", false);
                    chat.put("muted", false);
                    chat.put("createdBy", myUser);
                    store.upsertChat(chatId, chat);

                    if (github.isConfigured()) {
                        JSONObject remoteMeta = new JSONObject();
                        remoteMeta.put("id", chatId);
                        remoteMeta.put("type", "direct");
                        remoteMeta.put("members", members);
                        remoteMeta.put("createdBy", myUser);
                        remoteMeta.put("createdAt", System.currentTimeMillis());
                        github.putFile("chats/" + chatId + "/meta.json",
                                remoteMeta.toString(2),
                                "Create E2EE direct chat " + chatId,
                                true);
                    }
                }

                emitUsersList();
                emitChatsList();
                JSONObject openPayload = new JSONObject();
                openPayload.put("chatId", chatId);
                emitEvent("openChat", openPayload);
            } catch (Exception e) {
                emitToast("Could not start chat: " + e.getMessage(), "error");
            }
        });
    }

    @JavascriptInterface
    public void createGroupChat(String groupName, String membersCsv) {
        ioExecutor.execute(() -> {
            try {
                if (!requireApprovedSession()) return;
                JSONObject me = store.getProfile();
                String safeTitle = groupName == null ? "" : groupName.trim();
                if (safeTitle.length() < 2) {
                    emitToast("Enter a group name (at least 2 characters).", "warning");
                    return;
                }
                if (safeTitle.length() > 40) safeTitle = safeTitle.substring(0, 40);

                String myUser = me.optString("username", "");
                String myPub = crypto.getPublicKeyBase64();
                String chatId = "grp_" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);

                byte[] roomKey = crypto.generateRandomAes256Key();
                store.saveRoomKey(chatId, roomKey);

                Set<String> memberSet = new HashSet<>();
                memberSet.add(myUser);
                if (membersCsv != null && !membersCsv.trim().isEmpty()) {
                    for (String m : membersCsv.split(",")) {
                        JSONObject u = resolveUserByIdentifier(m.trim());
                        if (u != null && "approved".equals(u.optString("status", ""))) {
                            String uname = u.optString("username", "");
                            if (!uname.isEmpty()) memberSet.add(uname);
                        }
                    }
                }

                JSONObject usersMap = store.getUsersMap();
                JSONArray membersArr = new JSONArray();
                JSONObject wrappedKeys = new JSONObject();
                for (String member : memberSet) {
                    membersArr.put(member);
                    String pubKey = member.equals(myUser) ? myPub : null;
                    if (pubKey == null) {
                        JSONObject uObj = usersMap.optJSONObject(member);
                        if (uObj != null) pubKey = uObj.optString("publicKey", "");
                    }
                    if (pubKey != null && !pubKey.isEmpty()) {
                        wrappedKeys.put(member, crypto.wrapRoomKeyForPeer(roomKey, pubKey, chatId));
                    }
                }

                JSONObject chat = new JSONObject();
                chat.put("id", chatId);
                chat.put("type", "group");
                chat.put("title", safeTitle);
                chat.put("avatarColor", "#008069");
                chat.put("members", membersArr);
                chat.put("createdBy", myUser);
                chat.put("creatorPublicKey", myPub);
                chat.put("wrappedKeys", wrappedKeys);
                chat.put("inviteCode", PhoneUtils.generateInviteCode());
                chat.put("lastMessage", "Group created");
                chat.put("lastTimestamp", System.currentTimeMillis());
                chat.put("unreadCount", 0);
                chat.put("pinned", false);
                chat.put("muted", false);
                store.upsertChat(chatId, chat);

                if (github.isConfigured()) {
                    github.putFile("chats/" + chatId + "/meta.json",
                            chat.toString(2),
                            "Create E2EE group " + chatId,
                            true);
                }

                emitChatsList();
                JSONObject openPayload = new JSONObject();
                openPayload.put("chatId", chatId);
                emitEvent("openChat", openPayload);
                emitToast("Group \"" + safeTitle + "\" created.", "success");
            } catch (Exception e) {
                emitToast("Could not create group: " + e.getMessage(), "error");
            }
        });
    }

    @JavascriptInterface
    public void sendTextMessage(String chatId, String text, String replyToId) {
        ioExecutor.execute(() -> {
            try {
                if (!requireApprovedSession() || !LocalStore.isValidId(chatId)) return;
                String cleanText = text == null ? "" : text.trim();
                if (cleanText.isEmpty()) return;
                if (cleanText.length() > 4000) {
                    cleanText = cleanText.substring(0, 4000);
                }
                sendEncryptedPayloadInternal(chatId, "text", cleanText, null, replyToId);
            } catch (Exception e) {
                emitToast("Send failed: " + e.getMessage(), "error");
            }
        });
    }

    @JavascriptInterface
    public void toggleReaction(String chatId, String msgId, String emoji) {
        ioExecutor.execute(() -> {
            try {
                if (!requireApprovedSession() || !LocalStore.isValidId(chatId) || !LocalStore.isValidId(msgId)) return;
                if (emoji == null || emoji.trim().isEmpty() || emoji.length() > 8) return;
                String myUser = store.getActiveUsername();
                if (myUser == null) return;

                JSONArray arr = store.getMessages(chatId);
                boolean updated = false;
                for (int i = 0; i < arr.length(); i++) {
                    JSONObject m = arr.optJSONObject(i);
                    if (m != null && msgId.equals(m.optString("id", ""))) {
                        JSONObject reactions = m.optJSONObject("reactions");
                        if (reactions == null) reactions = new JSONObject();
                        if (emoji.equals(reactions.optString(myUser, ""))) {
                            reactions.remove(myUser);
                        } else {
                            reactions.put(myUser, emoji);
                        }
                        m.put("reactions", reactions);
                        updated = true;
                        break;
                    }
                }
                if (updated) {
                    store.saveMessages(chatId, arr);
                    emitChatMessages(chatId);
                    if (github.isConfigured()) {
                        JSONObject reactBody = new JSONObject();
                        reactBody.put("targetMsgId", msgId);
                        reactBody.put("emoji", emoji);
                        sendEncryptedPayloadInternal(chatId, "reaction", reactBody.toString(), null, null);
                    }
                }
            } catch (Exception ignored) {
            }
        });
    }

    @JavascriptInterface
    public void pickImage(String chatId) {
        if (LocalStore.isValidId(chatId) && isProfileApproved(store.getProfile())) {
            host.requestPickImage(chatId);
        }
    }

    @JavascriptInterface
    public void pickDocument(String chatId) {
        if (LocalStore.isValidId(chatId) && isProfileApproved(store.getProfile())) {
            host.requestPickDocument(chatId);
        }
    }

    @JavascriptInterface
    public void startVoiceRecording(String chatId) {
        if (LocalStore.isValidId(chatId) && isProfileApproved(store.getProfile())) {
            host.requestStartVoiceRecording(chatId);
        }
    }

    @JavascriptInterface
    public void stopVoiceRecording(boolean send) {
        host.requestStopVoiceRecording(send);
    }

    @JavascriptInterface
    public void loadEncryptedMedia(String chatId, String mediaId) {
        ioExecutor.execute(() -> {
            try {
                if (!requireApprovedSession() || !LocalStore.isValidId(chatId) || !LocalStore.isValidId(mediaId)) return;

                JSONObject cached = store.getMediaCache(mediaId);
                if (cached != null) {
                    emitEvent("mediaLoaded", cached);
                    return;
                }
                if (!github.isConfigured()) {
                    emitToast("Media is not cached locally.", "warning");
                    return;
                }

                GitHubBackendService.FileContent fc =
                        github.getFile("chats/" + chatId + "/media/" + mediaId + ".enc");
                if (fc == null) {
                    emitToast("Encrypted media unavailable.", "error");
                    return;
                }

                JSONObject env = new JSONObject(fc.contentUtf8);
                byte[] chatKey = resolveChatKey(chatId);
                String aad = env.optString("aad", chatId + "|media|" + mediaId);
                byte[] decrypted = crypto.decryptAesGcm(
                        chatKey, env.getString("iv"), env.getString("ct"), aad);

                JSONObject mediaObj = new JSONObject(new String(decrypted, StandardCharsets.UTF_8));
                mediaObj.put("mediaId", mediaId);
                mediaObj.put("chatId", chatId);
                store.saveMediaCache(mediaId, mediaObj);
                emitEvent("mediaLoaded", mediaObj);
            } catch (Exception e) {
                emitToast("Failed to decrypt media: " + e.getMessage(), "error");
            }
        });
    }

    @JavascriptInterface
    public String getSafetyInfo(String chatId) {
        JSONObject out = new JSONObject();
        try {
            String myPub = crypto.getPublicKeyBase64();
            out.put("myShortKeyId", crypto.getShortKeyId());
            out.put("myPublicKey", myPub);
            out.put("algorithm", "ECDH P-256 (secp256r1) + HKDF-SHA256 + AES-256-GCM");

            JSONObject chat = LocalStore.isValidId(chatId) ? store.getChat(chatId) : null;
            if (chat != null) {
                String type = chat.optString("type", "vault");
                out.put("chatTitle", chat.optString("title", "Encrypted Chat"));
                out.put("chatType", type);
                String peerPub = chat.optString("peerPublicKey", myPub);
                if (peerPub.isEmpty()) peerPub = myPub;
                out.put("peerShortKeyId", CryptoEngine.computeShortKeyId(peerPub));
                out.put("safetyNumber", CryptoEngine.computeSafetyNumber(myPub, peerPub));
            } else {
                out.put("chatTitle", "Your Device Identity");
                out.put("chatType", "identity");
                out.put("peerShortKeyId", crypto.getShortKeyId());
                out.put("safetyNumber", CryptoEngine.computeSafetyNumber(myPub, myPub));
            }
        } catch (Exception e) {
            try {
                out.put("error", e.getMessage());
            } catch (Exception ignored) {
            }
        }
        return out.toString();
    }

    @JavascriptInterface
    public void copyToClipboard(String text) {
        if (text == null) return;
        try {
            ClipboardManager cm = (ClipboardManager) context.getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("CipherChat", text));
                emitToast("Copied.", "info");
            }
        } catch (Exception ignored) {
        }
    }

    // ==================== CONTACTS, INVITE LINKS & CHAT TOOLS ====================

    @JavascriptInterface
    public void syncDeviceContacts() {
        if (isProfileApproved(store.getProfile())) {
            host.requestSyncContacts();
        }
    }

    public void onContactsPermissionDenied() {
        emitToast("Contacts permission denied.", "warning");
        try {
            JSONObject payload = new JSONObject();
            payload.put("permissionDenied", true);
            payload.put("onApp", new JSONArray());
            payload.put("invitable", new JSONArray());
            emitEvent("contactsSynced", payload);
        } catch (Exception ignored) {
        }
    }

    /**
     * Matches local device contacts privately on-device against registered workspace users
     * via domain-separated SHA-256 phone hashes. Never uploads raw phonebooks.
     */
    public void onDeviceContactsFetched(JSONArray rawContacts) {
        ioExecutor.execute(() -> {
            try {
                if (github.isConfigured()) {
                    try {
                        syncUsersOnlyInternal(false);
                    } catch (Exception ignored) {
                    }
                }
                JSONObject me = store.getProfile();
                String myUser = me != null ? me.optString("username", "") : "";
                JSONArray onApp = new JSONArray();
                JSONArray invitable = new JSONArray();

                if (rawContacts != null) {
                    for (int i = 0; i < rawContacts.length(); i++) {
                        JSONObject c = rawContacts.optJSONObject(i);
                        if (c == null) continue;
                        String phone = c.optString("phone", "");
                        if (phone.isEmpty()) continue;

                        JSONObject matched = store.findUserByPhone(phone);
                        if (matched != null) {
                            String matchedUser = matched.optString("username", "");
                            if (matchedUser.equals(myUser)) continue;
                            JSONObject item = new JSONObject();
                            item.put("contactName", c.optString("name", matched.optString("displayName", matchedUser)));
                            item.put("displayName", matched.optString("displayName", matchedUser));
                            item.put("username", matchedUser);
                            item.put("phone", phone);
                            item.put("phoneDisplay", c.optString("phoneDisplay", PhoneUtils.formatDisplayPhone(phone)));
                            item.put("avatarColor", matched.optString("avatarColor", pickDeterministicAvatarColor(matchedUser)));
                            item.put("status", matched.optString("status", "pending"));
                            onApp.put(item);
                        } else {
                            JSONObject item = new JSONObject();
                            item.put("contactName", c.optString("name", phone));
                            item.put("phone", phone);
                            item.put("phoneDisplay", c.optString("phoneDisplay", PhoneUtils.formatDisplayPhone(phone)));
                            invitable.put(item);
                        }
                    }
                }

                JSONObject payload = new JSONObject();
                payload.put("permissionDenied", false);
                payload.put("onApp", onApp);
                payload.put("invitable", invitable);
                emitEvent("contactsSynced", payload);
                emitToast("Synced " + (onApp.length() + invitable.length()) + " contacts.", "success");
            } catch (Exception e) {
                emitToast("Contact sync failed.", "error");
            }
        });
    }

    @JavascriptInterface
    public String getPersonalInviteLink() {
        JSONObject me = store.getProfile();
        if (me == null) return "";
        return PhoneUtils.buildPersonalInviteLink(me.optString("username", ""));
    }

    @JavascriptInterface
    public String getPersonalInviteBundle() {
        JSONObject out = new JSONObject();
        try {
            JSONObject me = store.getProfile();
            if (me == null) return "{}";
            String username = me.optString("username", "");
            String name = me.optString("displayName", username);
            out.put("appLink", PhoneUtils.buildPersonalInviteLink(username));
            out.put("downloadUrl", PhoneUtils.buildPersonalDownloadInviteUrl(username));
            out.put("shareText", PhoneUtils.buildPersonalInviteMessage(name, username));
        } catch (Exception ignored) {
        }
        return out.toString();
    }

    @JavascriptInterface
    public void sharePersonalInviteLink() {
        JSONObject me = store.getProfile();
        if (!isProfileApproved(me)) return;
        String username = me.optString("username", "");
        String name = me.optString("displayName", username);
        String msg = PhoneUtils.buildPersonalInviteMessage(name, username);
        host.requestShareText("Invite to CipherChat", msg);
    }

    @JavascriptInterface
    public void inviteContactBySms(String phoneNumber, String contactName) {
        JSONObject me = store.getProfile();
        if (!isProfileApproved(me)) return;
        String username = me.optString("username", "");
        String name = me.optString("displayName", username);
        String msg = PhoneUtils.buildPersonalInviteMessage(name, username);
        host.requestSmsInvite(phoneNumber, msg);
    }

    @JavascriptInterface
    public String getGroupInviteLink(String chatId) {
        if (!LocalStore.isValidId(chatId)) return "";
        JSONObject chat = store.getChat(chatId);
        JSONObject me = store.getProfile();
        if (chat == null || me == null || !"group".equals(chat.optString("type", ""))) return "";
        String code = chat.optString("inviteCode", "");
        if (code.isEmpty()) {
            code = PhoneUtils.generateInviteCode();
            try {
                chat.put("inviteCode", code);
                store.upsertChat(chatId, chat);
            } catch (Exception ignored) {
            }
        }
        return PhoneUtils.buildGroupInviteLink(chatId, code, me.optString("username", ""));
    }

    @JavascriptInterface
    public String getGroupInviteBundle(String chatId) {
        JSONObject out = new JSONObject();
        try {
            if (!LocalStore.isValidId(chatId)) return "{}";
            JSONObject chat = store.getChat(chatId);
            JSONObject me = store.getProfile();
            if (chat == null || me == null || !"group".equals(chat.optString("type", ""))) return "{}";
            String appLink = getGroupInviteLink(chatId);
            String code = chat.optString("inviteCode", "");
            String title = chat.optString("title", "Group");
            String username = me.optString("username", "");
            out.put("appLink", appLink);
            out.put("downloadUrl", PhoneUtils.buildGroupDownloadInviteUrl(chatId, code));
            out.put("shareText", PhoneUtils.buildGroupInviteMessage(title, chatId, code, username));
        } catch (Exception ignored) {
        }
        return out.toString();
    }

    @JavascriptInterface
    public void shareGroupInviteLink(String chatId) {
        if (!isProfileApproved(store.getProfile()) || !LocalStore.isValidId(chatId)) return;
        JSONObject chat = store.getChat(chatId);
        JSONObject me = store.getProfile();
        if (chat == null || me == null || !"group".equals(chat.optString("type", ""))) return;
        getGroupInviteLink(chatId);
        String code = chat.optString("inviteCode", "");
        String msg = PhoneUtils.buildGroupInviteMessage(
                chat.optString("title", "Group"), chatId, code, me.optString("username", ""));
        host.requestShareText("Group Invite", msg);
    }

    @JavascriptInterface
    public String resetGroupInviteLink(String chatId) {
        if (!isProfileApproved(store.getProfile()) || !LocalStore.isValidId(chatId)) return "";
        JSONObject chat = store.getChat(chatId);
        JSONObject me = store.getProfile();
        if (chat == null || me == null || !"group".equals(chat.optString("type", ""))) return "";
        String newCode = PhoneUtils.generateInviteCode();
        try {
            chat.put("inviteCode", newCode);
            store.upsertChat(chatId, chat);
            if (github.isConfigured()) {
                ioExecutor.execute(() -> {
                    try {
                        github.putFile("chats/" + chatId + "/meta.json",
                                chat.toString(2),
                                "Reset group invite link " + chatId,
                                true);
                    } catch (Exception ignored) {
                    }
                });
            }
            emitToast("Invite link reset.", "info");
        } catch (Exception ignored) {
        }
        return getGroupInviteBundle(chatId);
    }

    @JavascriptInterface
    public void requestQrCamera() {
        if (isProfileApproved(store.getProfile())) {
            host.requestCameraForQr();
        }
    }

    @JavascriptInterface
    public void pickQrImageFromGallery() {
        if (isProfileApproved(store.getProfile())) {
            host.requestPickQrImage();
        }
    }

    public void onCameraPermissionResult(boolean granted) {
        try {
            JSONObject obj = new JSONObject();
            obj.put("granted", granted);
            emitEvent("qrCameraPermission", obj);
            if (!granted) {
                emitToast("Camera permission denied.", "warning");
            }
        } catch (Exception ignored) {
        }
    }

    public void onQrImagePicked(String jpegBase64) {
        try {
            JSONObject obj = new JSONObject();
            obj.put("dataBase64", jpegBase64 == null ? "" : jpegBase64);
            emitEvent("qrImagePicked", obj);
        } catch (Exception ignored) {
        }
    }

    public void processPendingInviteIfReady() {
        if (!isProfileApproved(store.getProfile())) return;
        String pending = store.consumePendingInviteUri();
        if (pending != null && !pending.isEmpty()) {
            openInviteLink(pending);
        }
    }

    @JavascriptInterface
    public void openInviteLink(String rawLink) {
        ioExecutor.execute(() -> {
            try {
                if (!requireApprovedSession()) return;
                if (rawLink == null || rawLink.trim().isEmpty()) {
                    emitToast("Invalid QR or invite link.", "warning");
                    return;
                }
                String trimmed = rawLink.trim();
                int schemeIdx = trimmed.indexOf("cipherchat://");
                if (schemeIdx >= 0) {
                    trimmed = trimmed.substring(schemeIdx).split("\\s+")[0];
                } else {
                    int httpsIdx = trimmed.indexOf("https://");
                    if (httpsIdx >= 0) {
                        trimmed = trimmed.substring(httpsIdx).split("\\s+")[0];
                    }
                }
                Uri uri = Uri.parse(trimmed);
                String scheme = uri != null && uri.getScheme() != null ? uri.getScheme().toLowerCase(Locale.US) : "";

                if ("cipherchat".equals(scheme)) {
                    String hostPart = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.US);
                    if ("invite".equals(hostPart)) {
                        String u = uri.getQueryParameter("u");
                        String p = uri.getQueryParameter("p");
                        String target = (u != null && !u.isEmpty()) ? u : p;
                        if (target == null || target.isEmpty()) {
                            emitToast("Invalid invite link.", "error");
                            return;
                        }
                        createDirectChat(target);
                        return;
                    } else if ("group".equals(hostPart)) {
                        String chatId = LocalStore.sanitizeId(uri.getQueryParameter("id"));
                        String code = PhoneUtils.sanitizeInviteCode(uri.getQueryParameter("code"));
                        if (chatId.isEmpty() || code.isEmpty()) {
                            emitToast("Invalid group invite link.", "error");
                            return;
                        }
                        joinGroupByInviteInternal(chatId, code);
                        return;
                    }
                } else if ("https".equals(scheme) || "http".equals(scheme)) {
                    String grp = LocalStore.sanitizeId(uri.getQueryParameter("group"));
                    String code = PhoneUtils.sanitizeInviteCode(uri.getQueryParameter("code"));
                    if (!grp.isEmpty() && !code.isEmpty()) {
                        joinGroupByInviteInternal(grp, code);
                        return;
                    }
                    String u = uri.getQueryParameter("u");
                    if (u == null || u.isEmpty()) u = uri.getQueryParameter("invite");
                    if (u != null && !u.isEmpty()) {
                        createDirectChat(u);
                        return;
                    }
                }

                // Handle tel: URI QR codes
                if ("tel".equals(scheme)) {
                    String telNum = uri.getSchemeSpecificPart();
                    if (telNum != null && !telNum.trim().isEmpty()) {
                        createDirectChat(telNum.trim());
                        return;
                    }
                }

                // Handle standard vCard QR codes by extracting TEL line
                if (rawLink.toUpperCase(Locale.US).contains("BEGIN:VCARD")) {
                    for (String line : rawLink.split("\\r?\\n")) {
                        String upper = line.trim().toUpperCase(Locale.US);
                        if (upper.startsWith("TEL")) {
                            int colon = line.indexOf(':');
                            if (colon >= 0 && colon + 1 < line.length()) {
                                String phoneVal = line.substring(colon + 1).trim();
                                if (!phoneVal.isEmpty()) {
                                    createDirectChat(phoneVal);
                                    return;
                                }
                            }
                        }
                    }
                }

                // Fallback: bare phone number or @username
                createDirectChat(rawLink.trim());
            } catch (Exception e) {
                emitToast("Could not open invite link.", "error");
            }
        });
    }

    private void joinGroupByInviteInternal(String chatId, String inviteCode) throws Exception {
        JSONObject me = store.getProfile();
        String myUser = me.optString("username", "");

        JSONObject meta = store.getChat(chatId);
        if (meta == null && github.isConfigured()) {
            GitHubBackendService.FileContent fc = github.getFile("chats/" + chatId + "/meta.json");
            if (fc != null) {
                meta = new JSONObject(fc.contentUtf8);
            }
        }
        if (meta == null || !"group".equals(meta.optString("type", ""))) {
            emitToast("Group not found.", "error");
            return;
        }
        String expectedCode = meta.optString("inviteCode", "");
        if (expectedCode.isEmpty() || !expectedCode.equals(inviteCode)) {
            emitToast("Group invite link expired or invalid.", "error");
            return;
        }

        JSONArray members = meta.optJSONArray("members");
        if (members == null) members = new JSONArray();
        if (!isMemberOf(members, myUser)) {
            members.put(myUser);
            meta.put("members", members);
        }
        if (store.getRoomKey(chatId) == null) {
            JSONObject wrapped = meta.optJSONObject("wrappedKeys");
            String creatorPub = meta.optString("creatorPublicKey", "");
            if (wrapped != null && wrapped.has(myUser) && !creatorPub.isEmpty()) {
                byte[] rk = crypto.unwrapRoomKeyFromPeer(wrapped.getJSONObject(myUser), creatorPub, chatId);
                store.saveRoomKey(chatId, rk);
            } else {
                // Deterministic group key derivation fallback for invite-link joiners
                byte[] rk = CryptoEngine.sha256(("CipherChat-GroupInvite|" + chatId + "|" + expectedCode)
                        .getBytes(StandardCharsets.UTF_8));
                store.saveRoomKey(chatId, rk);
            }
        }

        store.upsertChat(chatId, meta);
        if (github.isConfigured()) {
            try {
                github.putFile("chats/" + chatId + "/meta.json",
                        meta.toString(2),
                        "@" + myUser + " joined group via invite",
                        true);
            } catch (Exception ignored) {
            }
        }

        emitChatsList();
        JSONObject openPayload = new JSONObject();
        openPayload.put("chatId", chatId);
        emitEvent("openChat", openPayload);
        emitToast("Joined \"" + meta.optString("title", "Group") + "\".", "success");
    }

    @JavascriptInterface
    public void togglePinChat(String chatId) {
        ioExecutor.execute(() -> {
            if (!requireApprovedSession() || !LocalStore.isValidId(chatId)) return;
            JSONObject chat = store.getChat(chatId);
            if (chat == null) return;
            try {
                boolean next = !chat.optBoolean("pinned", false);
                chat.put("pinned", next);
                store.upsertChat(chatId, chat);
                emitChatsList();
                emitToast(next ? "Chat pinned." : "Chat unpinned.", "info");
            } catch (Exception ignored) {
            }
        });
    }

    @JavascriptInterface
    public void toggleMuteChat(String chatId) {
        ioExecutor.execute(() -> {
            if (!requireApprovedSession() || !LocalStore.isValidId(chatId)) return;
            JSONObject chat = store.getChat(chatId);
            if (chat == null) return;
            try {
                boolean next = !chat.optBoolean("muted", false);
                chat.put("muted", next);
                store.upsertChat(chatId, chat);
                emitChatsList();
                emitToast(next ? "Chat muted." : "Chat unmuted.", "info");
            } catch (Exception ignored) {
            }
        });
    }

    @JavascriptInterface
    public void clearChatMessages(String chatId) {
        ioExecutor.execute(() -> {
            if (!requireApprovedSession() || !LocalStore.isValidId(chatId)) return;
            store.clearMessages(chatId);
            JSONObject chat = store.getChat(chatId);
            if (chat != null) {
                try {
                    chat.put("lastMessage", "");
                    chat.put("unreadCount", 0);
                    store.upsertChat(chatId, chat);
                } catch (Exception ignored) {
                }
            }
            emitChatMessages(chatId);
            emitChatsList();
            emitToast("Chat cleared.", "info");
        });
    }

    @JavascriptInterface
    public void deleteChat(String chatId) {
        ioExecutor.execute(() -> {
            if (!requireApprovedSession() || !LocalStore.isValidId(chatId)) return;
            JSONObject chat = store.getChat(chatId);
            if (chat == null || "vault".equals(chat.optString("type", ""))) {
                emitToast("Saved Messages cannot be deleted.", "warning");
                return;
            }
            if (chatId.equals(activeChatId)) activeChatId = null;
            store.deleteChat(chatId);
            emitChatsList();
            emitEvent("chatDeleted", new JSONObject());
            emitToast("Chat deleted.", "info");
        });
    }

    @JavascriptInterface
    public void toggleStarMessage(String chatId, String msgId) {
        ioExecutor.execute(() -> {
            if (!requireApprovedSession() || !LocalStore.isValidId(chatId) || !LocalStore.isValidId(msgId)) return;
            JSONArray arr = store.getMessages(chatId);
            boolean updated = false;
            boolean nextStar = false;
            for (int i = 0; i < arr.length(); i++) {
                JSONObject m = arr.optJSONObject(i);
                if (m != null && msgId.equals(m.optString("id", ""))) {
                    try {
                        nextStar = !m.optBoolean("starred", false);
                        m.put("starred", nextStar);
                        updated = true;
                    } catch (Exception ignored) {
                    }
                    break;
                }
            }
            if (updated) {
                store.saveMessages(chatId, arr);
                emitChatMessages(chatId);
                emitToast(nextStar ? "Message starred." : "Removed star.", "info");
            }
        });
    }

    @JavascriptInterface
    public String getStarredMessages() {
        JSONArray out = new JSONArray();
        try {
            if (!isProfileApproved(store.getProfile())) return "[]";
            String activeUser = store.getActiveUsername();
            JSONArray chats = buildSortedChatsArray(activeUser);
            for (int i = 0; i < chats.length(); i++) {
                JSONObject c = chats.optJSONObject(i);
                if (c == null) continue;
                String chatId = c.optString("id", "");
                String title = c.optString("title", "Chat");
                JSONArray msgs = store.getMessages(chatId);
                for (int j = 0; j < msgs.length(); j++) {
                    JSONObject m = msgs.optJSONObject(j);
                    if (m != null && m.optBoolean("starred", false)) {
                        JSONObject item = new JSONObject(m.toString());
                        item.put("chatId", chatId);
                        item.put("chatTitle", title);
                        out.put(item);
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return out.toString();
    }

    @JavascriptInterface
    public void forwardMessage(String fromChatId, String msgId, String toChatId) {
        ioExecutor.execute(() -> {
            try {
                if (!requireApprovedSession()
                        || !LocalStore.isValidId(fromChatId)
                        || !LocalStore.isValidId(msgId)
                        || !LocalStore.isValidId(toChatId)) return;
                JSONArray arr = store.getMessages(fromChatId);
                String textToForward = null;
                for (int i = 0; i < arr.length(); i++) {
                    JSONObject m = arr.optJSONObject(i);
                    if (m != null && msgId.equals(m.optString("id", ""))) {
                        textToForward = m.optString("text", "");
                        break;
                    }
                }
                if (textToForward == null || textToForward.trim().isEmpty()) {
                    emitToast("Nothing to forward.", "warning");
                    return;
                }
                sendEncryptedPayloadInternal(toChatId, "text", textToForward, null, null);
                emitToast("Message forwarded.", "success");
            } catch (Exception e) {
                emitToast("Forward failed.", "error");
            }
        });
    }

    private JSONObject resolveUserByIdentifier(String rawIdentifier) {
        if (rawIdentifier == null || rawIdentifier.trim().isEmpty()) return null;
        String trimmed = rawIdentifier.trim();
        if (PhoneUtils.looksLikePhoneQuery(trimmed)) {
            JSONObject found = store.findUserByPhone(trimmed);
            if (found == null && github.isConfigured()) {
                try {
                    syncUsersOnlyInternal(true);
                    found = store.findUserByPhone(trimmed);
                } catch (Exception ignored) {
                }
            }
            return found;
        }
        String uname = LocalStore.sanitizeId(trimmed);
        if (uname.isEmpty()) return null;
        JSONObject found = store.getUser(uname);
        if (found == null && github.isConfigured()) {
            try {
                GitHubBackendService.FileContent fc = github.getFile("users/" + uname + ".json");
                if (fc != null) {
                    found = new JSONObject(fc.contentUtf8);
                    store.upsertUser(uname, found);
                }
            } catch (Exception ignored) {
            }
        }
        return found;
    }

    // ==================== NATIVE MEDIA CALLBACKS ====================

    public void sendMediaFromNative(String chatId, String mediaType, String fileName,
                                    String mimeType, byte[] rawBytes, int durationSec) {
        ioExecutor.execute(() -> {
            try {
                if (!requireApprovedSession() || !LocalStore.isValidId(chatId)
                        || rawBytes == null || rawBytes.length == 0) {
                    emitToast("Could not read selected file.", "error");
                    return;
                }
                if (rawBytes.length > 1600 * 1024) {
                    emitToast("File too large (max 1.5 MB).", "warning");
                    return;
                }

                String mediaId = "med_" + UUID.randomUUID().toString().replace("-", "").substring(0, 14);
                String b64Data = Base64.encodeToString(rawBytes, Base64.NO_WRAP);

                JSONObject mediaPayload = new JSONObject();
                mediaPayload.put("mediaId", mediaId);
                mediaPayload.put("chatId", chatId);
                mediaPayload.put("mediaType", mediaType);
                mediaPayload.put("fileName", fileName);
                mediaPayload.put("mimeType", mimeType);
                mediaPayload.put("sizeBytes", rawBytes.length);
                mediaPayload.put("durationSec", durationSec);
                mediaPayload.put("dataBase64", b64Data);

                store.saveMediaCache(mediaId, mediaPayload);

                byte[] chatKey = resolveChatKey(chatId);
                String mediaAad = chatId + "|media|" + mediaId;
                JSONObject encryptedMedia = crypto.encryptAesGcm(
                        chatKey,
                        mediaPayload.toString().getBytes(StandardCharsets.UTF_8),
                        mediaAad
                );
                encryptedMedia.put("mediaId", mediaId);

                if (github.isConfigured()) {
                    github.putFile(
                            "chats/" + chatId + "/media/" + mediaId + ".enc",
                            encryptedMedia.toString(),
                            "Upload encrypted media " + mediaId,
                            false
                    );
                }

                JSONObject mediaMeta = new JSONObject();
                mediaMeta.put("mediaId", mediaId);
                mediaMeta.put("mediaType", mediaType);
                mediaMeta.put("fileName", fileName);
                mediaMeta.put("mimeType", mimeType);
                mediaMeta.put("sizeBytes", rawBytes.length);
                mediaMeta.put("durationSec", durationSec);
                mediaMeta.put("encryptedBytes", encryptedMedia.optString("ct", "").length());

                String caption = "image".equals(mediaType) ? "Encrypted Photo"
                        : ("voice".equals(mediaType) ? "Voice Message (" + durationSec + "s)" : fileName);
                sendEncryptedPayloadInternal(chatId, mediaType, caption, mediaMeta, null);
                emitEvent("mediaLoaded", mediaPayload);
            } catch (Exception e) {
                emitToast("Media encryption/upload failed: " + e.getMessage(), "error");
            }
        });
    }

    public void notifyVoiceState(boolean recording, String message) {
        try {
            JSONObject obj = new JSONObject();
            obj.put("recording", recording);
            obj.put("message", message == null ? "" : message);
            emitEvent("voiceState", obj);
        } catch (Exception ignored) {
        }
    }

    // ==================== CORE ENCRYPTION + GITHUB SYNC ====================

    private void refreshSelfApprovalFromGitHub(boolean notifyUser) {
        String activeUser = store.getActiveUsername();
        if (activeUser == null || !github.isConfigured()) return;
        try {
            GitHubBackendService.FileContent fc = github.getFile("users/" + activeUser + ".json");
            if (fc == null) return;
            JSONObject remote = new JSONObject(fc.contentUtf8);
            remote.put("_sha", fc.sha);
            String prevStatus = store.getProfile() != null ? store.getProfile().optString("status", "") : "";
            String newStatus = remote.optString("status", "pending");
            store.upsertUser(activeUser, remote);

            if (!newStatus.equals(prevStatus)) {
                if ("approved".equals(newStatus)) {
                    ensureVaultChatExists(remote);
                    emitAuthStateSnapshot();
                    syncUsersAndChatsInternal(true);
                    emitToast("Your account was approved! Welcome to CipherChat.", "success");
                } else {
                    emitAuthStateSnapshot();
                }
            } else if (notifyUser) {
                emitAuthStateSnapshot();
                emitToast("Status: " + newStatus.toUpperCase(Locale.US), "info");
            }
            emitGitHubStatus();
        } catch (Exception e) {
            if (notifyUser) {
                emitToast("Check failed: " + e.getMessage(), "error");
            }
        }
    }

    private void sendEncryptedPayloadInternal(String chatId, String type, String text,
                                              JSONObject mediaMeta, String replyToId) throws Exception {
        JSONObject me = store.getProfile();
        if (!isProfileApproved(me)) {
            throw new IllegalStateException("Approved account required");
        }
        String myUser = me.optString("username", "");
        String myName = me.optString("displayName", myUser);
        long now = System.currentTimeMillis();
        String msgId = "m_" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        String fileName = String.format(Locale.US, "%013d_%s.json", now, msgId);
        String repoPath = "chats/" + chatId + "/messages/" + fileName;

        JSONObject innerPlain = new JSONObject();
        innerPlain.put("id", msgId);
        innerPlain.put("type", type);
        innerPlain.put("text", text);
        innerPlain.put("sender", myUser);
        innerPlain.put("senderName", myName);
        innerPlain.put("timestamp", now);
        if (replyToId != null && !replyToId.isEmpty()) {
            innerPlain.put("replyToId", replyToId);
        }
        if (mediaMeta != null) {
            innerPlain.put("media", mediaMeta);
        }

        byte[] chatKey = resolveChatKey(chatId);
        String aad = chatId + "|" + msgId + "|" + myUser;
        JSONObject cipherObj = crypto.encryptAesGcm(
                chatKey,
                innerPlain.toString().getBytes(StandardCharsets.UTF_8),
                aad
        );

        JSONObject envelope = new JSONObject();
        envelope.put("v", 1);
        envelope.put("id", msgId);
        envelope.put("chatId", chatId);
        envelope.put("sender", myUser);
        envelope.put("senderPubKey", crypto.getPublicKeyBase64());
        envelope.put("timestamp", now);
        envelope.put("alg", cipherObj.getString("alg"));
        envelope.put("iv", cipherObj.getString("iv"));
        envelope.put("ct", cipherObj.getString("ct"));
        envelope.put("aad", aad);

        if (!"reaction".equals(type)) {
            JSONObject uiMsg = new JSONObject(innerPlain.toString());
            uiMsg.put("status", github.isConfigured() ? "sending" : "local_encrypted");
            uiMsg.put("cipherPreview", buildCipherInspectionObject(envelope));
            uiMsg.put("reactions", new JSONObject());
            store.upsertMessage(chatId, uiMsg);
            updateChatSummary(chatId, type, text, now, false);
            emitChatMessages(chatId);
            emitChatsList();
        }

        if (github.isConfigured()) {
            try {
                String commitSha = github.putFile(
                        repoPath,
                        envelope.toString(),
                        "E2EE msg " + msgId,
                        false
                );
                if (!"reaction".equals(type)) {
                    updateMessageDeliveryStatus(chatId, msgId, "delivered", commitSha);
                }
                emitGitHubStatus();
            } catch (Exception e) {
                if (!"reaction".equals(type)) {
                    updateMessageDeliveryStatus(chatId, msgId, "failed", "");
                }
                emitGitHubStatus();
                emitToast("Could not deliver message right now.", "error");
            }
        }
    }

    private void syncUsersOnlyInternal(boolean force) throws Exception {
        String usersEtag = force ? null : store.getEtag("users");
        GitHubBackendService.ListResult userList = github.listDirectory("users", usersEtag);
        if (!userList.notModified && !userList.notFound) {
            if (userList.etag != null) store.saveEtag("users", userList.etag);
            JSONObject existingUsers = store.getUsersMap();
            for (GitHubBackendService.RepoFile f : userList.files) {
                if ("file".equals(f.type) && f.name.endsWith(".json")) {
                    String uname = f.name.substring(0, f.name.length() - 5);
                    if (!LocalStore.isValidId(uname)) continue;
                    JSONObject cached = existingUsers.optJSONObject(uname);
                    if (cached == null || !f.sha.equals(cached.optString("_sha", ""))) {
                        GitHubBackendService.FileContent fc = github.getFile(f.path);
                        if (fc != null) {
                            JSONObject uObj = new JSONObject(fc.contentUtf8);
                            uObj.put("_sha", fc.sha);
                            store.upsertUser(uname, uObj);
                        }
                    }
                }
            }
        }
    }

    private void syncUsersAndChatsInternal(boolean force) {
        if (!github.isConfigured()) return;
        JSONObject me = store.getProfile();
        if (!isProfileApproved(me)) return;
        String myUser = me.optString("username", "");

        try {
            syncUsersOnlyInternal(force);
            emitUsersList();

            String chatsEtag = force ? null : store.getEtag("chats");
            GitHubBackendService.ListResult chatDirs = github.listDirectory("chats", chatsEtag);
            if (!chatDirs.notModified && !chatDirs.notFound) {
                if (chatDirs.etag != null) store.saveEtag("chats", chatDirs.etag);
                JSONObject usersMap = store.getUsersMap();
                for (GitHubBackendService.RepoFile dir : chatDirs.files) {
                    if (!"dir".equals(dir.type) || !LocalStore.isValidId(dir.name)) continue;
                    String chatId = dir.name;
                    if (store.getChat(chatId) == null) {
                        GitHubBackendService.FileContent metaFc = github.getFile("chats/" + chatId + "/meta.json");
                        if (metaFc == null) continue;
                        JSONObject meta = new JSONObject(metaFc.contentUtf8);
                        if (!isMemberOf(meta.optJSONArray("members"), myUser)) continue;

                        String type = meta.optString("type", "direct");
                        if ("direct".equals(type)) {
                            String peerUser = findPeer(meta.optJSONArray("members"), myUser);
                            JSONObject peerObj = usersMap.optJSONObject(peerUser);
                            if (peerObj == null && LocalStore.isValidId(peerUser)) {
                                GitHubBackendService.FileContent pfc = github.getFile("users/" + peerUser + ".json");
                                if (pfc != null) {
                                    peerObj = new JSONObject(pfc.contentUtf8);
                                    store.upsertUser(peerUser, peerObj);
                                }
                            }
                            meta.put("peerUsername", peerUser);
                            meta.put("title", peerObj != null ? peerObj.optString("displayName", peerUser) : peerUser);
                            meta.put("peerPublicKey", peerObj != null ? peerObj.optString("publicKey", "") : "");
                            meta.put("avatarColor", peerObj != null ? peerObj.optString("avatarColor", "#008069") : "#008069");
                        } else if ("group".equals(type)) {
                            JSONObject wrappedKeys = meta.optJSONObject("wrappedKeys");
                            String creatorPub = meta.optString("creatorPublicKey", "");
                            if (wrappedKeys != null && wrappedKeys.has(myUser) && !creatorPub.isEmpty()) {
                                try {
                                    byte[] roomKey = crypto.unwrapRoomKeyFromPeer(
                                            wrappedKeys.getJSONObject(myUser), creatorPub, chatId);
                                    store.saveRoomKey(chatId, roomKey);
                                } catch (Exception ignored) {
                                }
                            }
                        }
                        meta.put("lastMessage", "");
                        meta.put("lastTimestamp", meta.optLong("createdAt", System.currentTimeMillis()));
                        meta.put("unreadCount", 0);
                        store.upsertChat(chatId, meta);
                    }
                    if (!chatId.equals(activeChatId)) {
                        syncChatMessagesInternal(chatId, false);
                    }
                }
                emitChatsList();
            }
            emitGitHubStatus();
        } catch (Exception ignored) {
            emitGitHubStatus();
        }
    }

    private void syncChatMessagesInternal(String chatId, boolean force) {
        if (!github.isConfigured() || !LocalStore.isValidId(chatId)) return;
        try {
            String etagKey = "msg_" + chatId;
            String prevEtag = force ? null : store.getEtag(etagKey);
            GitHubBackendService.ListResult list =
                    github.listDirectory("chats/" + chatId + "/messages", prevEtag);
            if (list.notModified || list.notFound) {
                return;
            }
            if (list.etag != null) {
                store.saveEtag(etagKey, list.etag);
            }

            JSONArray existing = store.getMessages(chatId);
            Set<String> knownIds = new HashSet<>();
            for (int i = 0; i < existing.length(); i++) {
                JSONObject m = existing.optJSONObject(i);
                if (m != null) knownIds.add(m.optString("id", ""));
            }

            byte[] chatKey = resolveChatKey(chatId);
            String myUser = store.getActiveUsername();
            if (myUser == null) myUser = "";
            boolean changed = false;

            Collections.sort(list.files, Comparator.comparing(f -> f.name));

            for (GitHubBackendService.RepoFile f : list.files) {
                if (!"file".equals(f.type) || !f.name.endsWith(".json")) continue;
                String msgId = extractMsgIdFromFileName(f.name);
                if (msgId != null && knownIds.contains(msgId)) continue;

                GitHubBackendService.FileContent fc = github.getFile(f.path);
                if (fc == null) continue;

                try {
                    JSONObject env = new JSONObject(fc.contentUtf8);
                    String id = env.optString("id", msgId);
                    if (knownIds.contains(id)) continue;

                    String aad = env.optString("aad",
                            chatId + "|" + id + "|" + env.optString("sender", ""));
                    byte[] plainBytes = crypto.decryptAesGcm(
                            chatKey, env.getString("iv"), env.getString("ct"), aad);
                    JSONObject plain = new JSONObject(new String(plainBytes, StandardCharsets.UTF_8));
                    String type = plain.optString("type", "text");

                    if ("reaction".equals(type)) {
                        applyReactionEnvelope(chatId, env.optString("sender", ""), plain.optString("text", ""));
                        changed = true;
                        continue;
                    }

                    plain.put("status", "delivered");
                    plain.put("cipherPreview", buildCipherInspectionObject(env));
                    if (!plain.has("reactions")) {
                        plain.put("reactions", new JSONObject());
                    }

                    boolean isNew = store.upsertMessage(chatId, plain);
                    if (isNew) {
                        knownIds.add(id);
                        changed = true;
                        boolean incrementUnread = !chatId.equals(activeChatId)
                                && !myUser.equals(plain.optString("sender", ""));
                        updateChatSummary(chatId, type, plain.optString("text", ""),
                                plain.optLong("timestamp", System.currentTimeMillis()), incrementUnread);
                    }
                } catch (Exception ignored) {
                }
            }

            if (changed) {
                sortMessagesByTime(chatId);
                if (chatId.equals(activeChatId)) {
                    emitChatMessages(chatId);
                }
                emitChatsList();
            }
            emitGitHubStatus();
        } catch (Exception ignored) {
        }
    }

    private void applyReactionEnvelope(String chatId, String sender, String jsonText) {
        try {
            JSONObject body = new JSONObject(jsonText);
            String targetId = body.optString("targetMsgId", "");
            String emoji = body.optString("emoji", "");
            if (targetId.isEmpty() || emoji.isEmpty()) return;
            JSONArray arr = store.getMessages(chatId);
            for (int i = 0; i < arr.length(); i++) {
                JSONObject m = arr.optJSONObject(i);
                if (m != null && targetId.equals(m.optString("id", ""))) {
                    JSONObject reactions = m.optJSONObject("reactions");
                    if (reactions == null) reactions = new JSONObject();
                    reactions.put(sender, emoji);
                    m.put("reactions", reactions);
                    store.saveMessages(chatId, arr);
                    break;
                }
            }
        } catch (Exception ignored) {
        }
    }

    private byte[] resolveChatKey(String chatId) throws Exception {
        JSONObject chat = store.getChat(chatId);
        if (chat == null) {
            return crypto.deriveSelfVaultKey(chatId);
        }
        String type = chat.optString("type", "vault");
        if ("vault".equals(type)) {
            return crypto.deriveSelfVaultKey(chatId);
        }
        if ("group".equals(type)) {
            byte[] cached = store.getRoomKey(chatId);
            if (cached != null) return cached;
            String myUser = store.getActiveUsername();
            JSONObject wrapped = chat.optJSONObject("wrappedKeys");
            String creatorPub = chat.optString("creatorPublicKey", "");
            if (myUser != null && wrapped != null && wrapped.has(myUser) && !creatorPub.isEmpty()) {
                byte[] unwrapped = crypto.unwrapRoomKeyFromPeer(
                        wrapped.getJSONObject(myUser), creatorPub, chatId);
                store.saveRoomKey(chatId, unwrapped);
                return unwrapped;
            }
            throw new IllegalStateException("Missing wrapped group key");
        }
        String myUser = store.getActiveUsername();
        String peerUser = findPeer(chat.optJSONArray("members"), myUser == null ? "" : myUser);
        JSONObject peerObj = store.getUser(peerUser);
        String peerPub = peerObj != null ? peerObj.optString("publicKey", "") : chat.optString("peerPublicKey", "");
        if (peerPub.isEmpty()) {
            throw new IllegalStateException("Peer ECDH public key unavailable");
        }
        return crypto.deriveDirectChatKey(peerPub, chatId);
    }

    private void ensureVaultChatExists(JSONObject profile) throws Exception {
        String username = profile.optString("username", "");
        if (!LocalStore.isValidId(username)) return;
        String vaultId = "vault_" + username;
        if (store.getChat(vaultId) == null) {
            JSONObject vault = new JSONObject();
            vault.put("id", vaultId);
            vault.put("type", "vault");
            vault.put("title", "Saved Messages");
            vault.put("peerUsername", username);
            vault.put("peerPublicKey", crypto.getPublicKeyBase64());
            vault.put("avatarColor", "#008069");
            vault.put("bio", "");
            JSONArray members = new JSONArray();
            members.put(username);
            vault.put("members", members);
            vault.put("lastMessage", "");
            vault.put("lastTimestamp", System.currentTimeMillis());
            vault.put("unreadCount", 0);
            store.upsertChat(vaultId, vault);
        }
    }

    // ==================== AUTH & SANITIZATION HELPERS ====================

    private boolean isProfileApproved(JSONObject profile) {
        return profile != null && "approved".equals(profile.optString("status", ""));
    }

    private boolean isApprovedAdmin() {
        JSONObject me = store.getProfile();
        return isProfileApproved(me) && "admin".equals(me.optString("role", ""));
    }

    private boolean requireApprovedSession() {
        if (!isProfileApproved(store.getProfile())) {
            emitToast("Account approval required to access messaging.", "warning");
            return false;
        }
        return true;
    }

    private static JSONObject stripPasswordFields(JSONObject src) {
        JSONObject copy = new JSONObject();
        if (src == null) return copy;
        Iterator<String> keys = src.keys();
        while (keys.hasNext()) {
            String k = keys.next();
            if ("passwordHash".equals(k) || "passwordSalt".equals(k) || "passwordIter".equals(k) || "_sha".equals(k)) {
                continue;
            }
            try {
                copy.put(k, src.get(k));
            } catch (Exception ignored) {
            }
        }
        return copy;
    }

    private void updateChatSummary(String chatId, String type, String text, long ts, boolean incrementUnread) {
        try {
            JSONObject chat = store.getChat(chatId);
            if (chat == null) return;
            String preview = "image".equals(type) ? "Photo (Encrypted)"
                    : ("voice".equals(type) ? "Voice message (Encrypted)"
                    : ("file".equals(type) ? "File: " + text : text));
            chat.put("lastMessage", preview);
            chat.put("lastTimestamp", ts);
            if (incrementUnread) {
                chat.put("unreadCount", chat.optInt("unreadCount", 0) + 1);
            }
            store.upsertChat(chatId, chat);
        } catch (Exception ignored) {
        }
    }

    private void updateMessageDeliveryStatus(String chatId, String msgId, String status, String sha) {
        JSONArray arr = store.getMessages(chatId);
        for (int i = 0; i < arr.length(); i++) {
            JSONObject m = arr.optJSONObject(i);
            if (m != null && msgId.equals(m.optString("id", ""))) {
                try {
                    m.put("status", status);
                    if (sha != null && !sha.isEmpty()) {
                        m.put("commitSha", sha);
                    }
                } catch (Exception ignored) {
                }
                break;
            }
        }
        store.saveMessages(chatId, arr);
        if (chatId.equals(activeChatId)) {
            emitChatMessages(chatId);
        }
    }

    private void sortMessagesByTime(String chatId) {
        JSONArray arr = store.getMessages(chatId);
        List<JSONObject> list = new ArrayList<>();
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.optJSONObject(i);
            if (o != null) list.add(o);
        }
        Collections.sort(list, Comparator.comparingLong(o -> o.optLong("timestamp", 0L)));
        JSONArray sorted = new JSONArray();
        for (JSONObject o : list) sorted.put(o);
        store.saveMessages(chatId, sorted);
    }

    private JSONObject buildCipherInspectionObject(JSONObject envelope) throws Exception {
        JSONObject info = new JSONObject();
        info.put("alg", envelope.optString("alg", "ECDH-P256+HKDF-SHA256+AES-256-GCM"));
        info.put("iv", envelope.optString("iv", ""));
        info.put("ct", envelope.optString("ct", ""));
        info.put("aad", envelope.optString("aad", ""));
        return info;
    }

    private JSONArray buildSortedChatsArray(String forUser) {
        JSONObject map = store.getChatsMap();
        List<JSONObject> list = new ArrayList<>();
        JSONObject usersMap = store.getUsersMap();
        Iterator<String> it = map.keys();
        while (it.hasNext()) {
            JSONObject c = map.optJSONObject(it.next());
            if (c == null) continue;
            if (forUser != null && !isMemberOf(c.optJSONArray("members"), forUser)) {
                continue;
            }
            // Dynamically resolve peer title/avatar for current viewer in 1:1 chats
            if ("direct".equals(c.optString("type", "")) && forUser != null) {
                try {
                    JSONObject view = new JSONObject(c.toString());
                    String peer = findPeer(c.optJSONArray("members"), forUser);
                    JSONObject pObj = usersMap.optJSONObject(peer);
                    view.put("peerUsername", peer);
                    if (pObj != null) {
                        view.put("title", pObj.optString("displayName", peer));
                        view.put("avatarColor", pObj.optString("avatarColor", "#008069"));
                        view.put("peerPublicKey", pObj.optString("publicKey", ""));
                    }
                    list.add(view);
                    continue;
                } catch (Exception ignored) {
                }
            }
            list.add(c);
        }
        Collections.sort(list, (a, b) -> {
            boolean pinA = a.optBoolean("pinned", false);
            boolean pinB = b.optBoolean("pinned", false);
            if (pinA != pinB) return pinA ? -1 : 1;
            return Long.compare(b.optLong("lastTimestamp", 0L), a.optLong("lastTimestamp", 0L));
        });
        JSONArray arr = new JSONArray();
        for (JSONObject c : list) arr.put(c);
        return arr;
    }

    private JSONArray buildPublicUsersArray() {
        JSONObject map = store.getUsersMap();
        List<JSONObject> list = new ArrayList<>();
        Iterator<String> it = map.keys();
        while (it.hasNext()) {
            JSONObject u = map.optJSONObject(it.next());
            if (u != null) list.add(stripPasswordFields(u));
        }
        Collections.sort(list, Comparator.comparing(u -> u.optString("displayName", "")));
        JSONArray arr = new JSONArray();
        for (JSONObject u : list) arr.put(u);
        return arr;
    }

    private static boolean isMemberOf(JSONArray members, String username) {
        if (members == null || username == null) return false;
        for (int i = 0; i < members.length(); i++) {
            if (username.equals(members.optString(i, ""))) return true;
        }
        return false;
    }

    private static String findPeer(JSONArray members, String myUser) {
        if (members == null) return "";
        for (int i = 0; i < members.length(); i++) {
            String u = members.optString(i, "");
            if (!u.equals(myUser)) return u;
        }
        return myUser;
    }

    private static String extractMsgIdFromFileName(String name) {
        int idx = name.indexOf('_');
        int dot = name.lastIndexOf('.');
        if (idx > 0 && dot > idx + 1) {
            return name.substring(idx + 1, dot);
        }
        return null;
    }

    private static String pickDeterministicAvatarColor(String username) {
        final String[] palette = new String[]{
                "#008069", "#0284C7", "#7C3AED", "#0F766E", "#D97706", "#DB2777"
        };
        if (username == null || username.isEmpty()) {
            return palette[0];
        }
        int hash = username.hashCode();
        int idx = (hash == Integer.MIN_VALUE) ? 0 : Math.abs(hash) % palette.length;
        return palette[idx];
    }

    // ==================== EVENT EMITTERS TO WEBVIEW ====================

    private void emitEvent(String name, Object payload) {
        host.dispatchToJs(name, payload == null ? "{}" : payload.toString());
    }

    private void emitAuthStateSnapshot() {
        emitEvent("authStateChanged", getBootstrapState());
    }

    private void emitChatsList() {
        String activeUser = store.getActiveUsername();
        emitEvent("chatsUpdated", buildSortedChatsArray(activeUser));
    }

    private void emitUsersList() {
        emitEvent("usersUpdated", buildPublicUsersArray());
    }

    private void emitGitHubStatus() {
        emitEvent("githubStatus", github.getStatusSnapshot());
    }

    private void emitChatMessages(String chatId) {
        try {
            JSONObject payload = new JSONObject();
            payload.put("chatId", chatId);
            payload.put("messages", store.getMessages(chatId));
            emitEvent("messagesUpdated", payload);
        } catch (Exception ignored) {
        }
    }

    private void emitToast(String message, String level) {
        try {
            JSONObject payload = new JSONObject();
            payload.put("message", message);
            payload.put("level", level);
            emitEvent("toast", payload);
        } catch (Exception ignored) {
        }
    }
}
