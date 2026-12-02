(function () {
    'use strict';

    const bridge = window.AndroidBridge || null;

    const state = {
        profile: null,
        hasAnyAdmin: false,
        github: { configured: false, online: false },
        theme: 'oled',
        chats: [],
        users: [],
        deviceContactsOnApp: [],
        deviceContactsInvitable: [],
        activeChatId: null,
        messagesByChat: {},
        mediaCache: {},
        chatFilter: 'all',
        chatSearch: '',
        inChatSearch: '',
        replyTo: null,
        activeTab: 'tabChats',
        authMode: 'login',
        selectedMessage: null,
        inviteModalMode: 'personal',
        inviteModalChatId: null,
        inviteModalTab: 'code',
        inviteShareText: '',
        qrStream: null,
        qrScanTimer: null,
        qrDetector: null,
        qrScanningBusy: false,
        recording: false,
        recSeconds: 0,
        recTimer: null,
        playingAudio: null,
        playingMediaId: null
    };

    // ==================== SAFE DOM HELPERS ====================

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    function icon(faClasses) {
        const i = document.createElement('i');
        i.className = faClasses;
        return i;
    }

    function clearEl(node) {
        while (node.firstChild) node.removeChild(node.firstChild);
    }

    function getInitials(name) {
        if (!name) return '?';
        const parts = String(name).trim().split(/\s+/);
        if (parts.length === 1) return parts[0].substring(0, 2).toUpperCase();
        return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
    }

    function formatTime(ts) {
        if (!ts) return '';
        const d = new Date(Number(ts));
        if (isNaN(d.getTime())) return '';
        const now = new Date();
        if (d.toDateString() === now.toDateString()) {
            return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        }
        return d.toLocaleDateString([], { month: 'short', day: 'numeric' });
    }

    function formatBytes(bytes) {
        const n = Number(bytes || 0);
        if (n < 1024) return n + ' B';
        if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
        return (n / (1024 * 1024)).toFixed(2) + ' MB';
    }

    function buildSafeMediaDataUri(mimeType, base64Data) {
        const allowed = ['image/jpeg', 'image/png', 'image/webp', 'audio/mp4', 'audio/aac'];
        if (!allowed.includes(mimeType)) return null;
        if (typeof base64Data !== 'string' || !/^[A-Za-z0-9+/=]+$/.test(base64Data)) return null;
        return 'data:' + mimeType + ';base64,' + base64Data;
    }

    function showToast(message, level) {
        const container = document.getElementById('toastContainer');
        const t = el('div', 'cc-toast ' + (level || 'info'), message);
        container.appendChild(t);
        setTimeout(() => {
            if (t.parentNode) t.parentNode.removeChild(t);
        }, 2800);
    }

    // ==================== BOOTSTRAP & AUTH ====================

    function init() {
        bindEvents();
        if (!bridge) return;
        try {
            applyBootstrapSnapshot(JSON.parse(bridge.getBootstrapState()));
        } catch (err) {
            showToast('Failed to load session.', 'error');
        }
    }

    function applyBootstrapSnapshot(boot) {
        if (!boot || typeof boot !== 'object') return;
        state.profile = boot.profile || null;
        state.hasAnyAdmin = Boolean(boot.hasAnyAdmin);
        state.github = boot.github || state.github;
        state.theme = boot.theme === 'light' ? 'light' : 'oled';
        state.chats = Array.isArray(boot.chats) ? boot.chats : [];
        state.users = Array.isArray(boot.users) ? boot.users : [];

        applyTheme(state.theme, false);
        routeByAuthState();
    }

    function routeByAuthState() {
        const authEl = document.getElementById('authScreen');
        const waitEl = document.getElementById('approvalWaitScreen');
        const shellEl = document.getElementById('appShell');

        authEl.classList.add('d-none');
        waitEl.classList.add('d-none');
        shellEl.classList.add('d-none');

        if (!state.profile) {
            state.activeChatId = null;
            state.deviceContactsOnApp = [];
            state.deviceContactsInvitable = [];
            shellEl.classList.remove('chat-open');
            setAuthMode(state.hasAnyAdmin ? 'login' : 'signup');
            authEl.classList.remove('d-none');
            return;
        }

        if (state.profile.status !== 'approved') {
            renderApprovalWaitScreen();
            waitEl.classList.remove('d-none');
            return;
        }

        shellEl.classList.remove('d-none');
        renderAll();
        if (window.innerWidth >= 768 && state.chats.length > 0 && !state.activeChatId) {
            openChat(state.chats[0].id);
        }
    }

    function setAuthMode(mode) {
        state.authMode = mode === 'signup' ? 'signup' : 'login';
        document.getElementById('loginForm').classList.toggle('d-none', state.authMode !== 'login');
        document.getElementById('signupForm').classList.toggle('d-none', state.authMode !== 'signup');
        document.getElementById('tabBtnLogin').classList.toggle('active', state.authMode === 'login');
        document.getElementById('tabBtnSignup').classList.toggle('active', state.authMode === 'signup');
    }

    function renderApprovalWaitScreen() {
        const p = state.profile;
        if (!p) return;
        const isRejected = p.status === 'rejected';

        const halo = document.getElementById('waitHaloIcon');
        const sym = document.getElementById('waitIconSymbol');
        const pill = document.getElementById('waitStatusPill');
        const heading = document.getElementById('waitHeading');

        if (isRejected) {
            halo.className = 'wait-halo rejected mx-auto mb-3';
            sym.className = 'fa-solid fa-ban';
            pill.className = 'status-pill pill-rejected ms-2';
            pill.textContent = 'Declined';
            heading.textContent = 'Access Declined';
        } else {
            halo.className = 'wait-halo pending mx-auto mb-3';
            sym.className = 'fa-solid fa-clock';
            pill.className = 'status-pill pill-pending ms-2';
            pill.textContent = 'Pending';
            heading.textContent = 'Waiting for Approval';
        }
        document.getElementById('waitUserHandle').textContent = p.phoneDisplay || ('@' + p.username);
    }

    function applyTheme(mode, notifyNative) {
        state.theme = mode === 'light' ? 'light' : 'oled';
        document.documentElement.setAttribute('data-theme', state.theme);
        const iconEl = document.getElementById('themeIcon');
        if (iconEl) iconEl.className = state.theme === 'oled' ? 'fa-solid fa-sun' : 'fa-solid fa-moon';
        const sIcon = document.getElementById('settingsThemeIcon');
        const sVal = document.getElementById('settingsThemeValue');
        if (sIcon) sIcon.className = state.theme === 'oled' ? 'fa-solid fa-moon text-emerald' : 'fa-solid fa-sun text-warning';
        if (sVal) sVal.textContent = state.theme === 'oled' ? 'OLED Dark' : 'Light';
        if (notifyNative && bridge) bridge.setThemeMode(state.theme);
    }

    // ==================== RENDERING ====================

    function renderAll() {
        renderGitHubStatus();
        renderChatsList();
        renderPeopleAndApprovals();
        renderDeviceContacts();
        renderAccountCard();
    }

    function renderGitHubStatus() {
        const gh = state.github || {};
        const dot = document.getElementById('headerSyncDot');
        if (!dot) return;
        if (gh.online) {
            dot.className = 'status-dot dot-online';
        } else {
            dot.className = 'status-dot dot-local';
        }
    }

    function renderChatsList() {
        const container = document.getElementById('chatListContainer');
        clearEl(container);

        const q = state.chatSearch.trim().toLowerCase();
        const filtered = state.chats.filter(c => {
            if (state.chatFilter !== 'all' && c.type !== state.chatFilter) return false;
            if (q) {
                const hay = ((c.title || '') + ' ' + (c.lastMessage || '') + ' ' + (c.peerUsername || '') + ' ' + (c.peerPhone || '')).toLowerCase();
                return hay.includes(q);
            }
            return true;
        });

        if (filtered.length === 0) {
            const empty = el('div', 'text-center py-5 text-muted-cc');
            empty.appendChild(icon('fa-solid fa-comments fa-2x mb-2 d-block opacity-50'));
            empty.appendChild(el('div', 'small', 'No chats yet'));
            container.appendChild(empty);
            return;
        }

        filtered.forEach(chat => {
            const row = el('div', 'chat-row' + (chat.id === state.activeChatId ? ' selected' : ''));
            row.addEventListener('click', () => openChat(chat.id));

            const avatar = el('div', 'avatar-circle');
            avatar.style.background = chat.avatarColor || '#008069';
            if (chat.type === 'vault') avatar.appendChild(icon('fa-solid fa-bookmark'));
            else if (chat.type === 'group') avatar.appendChild(icon('fa-solid fa-users'));
            else avatar.textContent = getInitials(chat.title);

            const body = el('div', 'chat-row-body');
            const top = el('div', 'chat-row-top');
            top.appendChild(el('div', 'chat-row-title', chat.title || 'Chat'));
            top.appendChild(el('div', 'chat-row-time', formatTime(chat.lastTimestamp)));

            const bottom = el('div', 'chat-row-bottom');
            bottom.appendChild(el('div', 'chat-row-preview', chat.lastMessage || ''));

            const rightFlags = el('div', 'chat-flags');
            if (chat.muted) rightFlags.appendChild(icon('fa-solid fa-bell-slash'));
            if (chat.pinned) rightFlags.appendChild(icon('fa-solid fa-thumbtack'));
            if (chat.unreadCount && chat.unreadCount > 0) {
                rightFlags.appendChild(el('span', 'unread-badge', String(chat.unreadCount)));
            }
            if (rightFlags.childNodes.length > 0) bottom.appendChild(rightFlags);

            body.appendChild(top);
            body.appendChild(bottom);
            row.appendChild(avatar);
            row.appendChild(body);
            container.appendChild(row);
        });
    }

    function renderDeviceContacts() {
        const onAppSec = document.getElementById('deviceOnAppSection');
        const onAppWrap = document.getElementById('deviceOnAppContainer');
        const invSec = document.getElementById('deviceInviteSection');
        const invWrap = document.getElementById('deviceInviteContainer');
        clearEl(onAppWrap);
        clearEl(invWrap);

        if (state.deviceContactsOnApp.length > 0) {
            onAppSec.classList.remove('d-none');
            document.getElementById('deviceOnAppCount').textContent = String(state.deviceContactsOnApp.length);
            state.deviceContactsOnApp.forEach(c => {
                const row = el('div', 'user-row');
                const av = el('div', 'avatar-circle sm');
                av.style.background = c.avatarColor || '#008069';
                av.textContent = getInitials(c.contactName || c.displayName);

                const info = el('div', 'flex-grow-1 min-w-0');
                info.appendChild(el('div', 'fw-semibold text-truncate', c.contactName || c.displayName));
                info.appendChild(el('div', 'small text-muted-cc mono-text text-truncate',
                    (c.phoneDisplay || '') + (c.username ? ' · @' + c.username : '')));

                const btn = el('button', 'btn btn-sm cc-btn-primary px-3 flex-shrink-0',
                    c.status === 'approved' ? 'Chat' : 'Pending');
                btn.type = 'button';
                btn.disabled = c.status !== 'approved';
                btn.addEventListener('click', () => bridge && bridge.createDirectChat(c.username));

                row.appendChild(av);
                row.appendChild(info);
                row.appendChild(btn);
                onAppWrap.appendChild(row);
            });
        } else {
            onAppSec.classList.add('d-none');
        }

        if (state.deviceContactsInvitable.length > 0) {
            invSec.classList.remove('d-none');
            document.getElementById('deviceInviteCount').textContent = String(state.deviceContactsInvitable.length);
            state.deviceContactsInvitable.forEach(c => {
                const row = el('div', 'user-row');
                const av = el('div', 'avatar-circle sm');
                av.style.background = '#252D35';
                av.textContent = getInitials(c.contactName || c.phoneDisplay);

                const info = el('div', 'flex-grow-1 min-w-0');
                info.appendChild(el('div', 'fw-semibold text-truncate', c.contactName || c.phoneDisplay));
                info.appendChild(el('div', 'small text-muted-cc mono-text text-truncate', c.phoneDisplay || c.phone));

                const btn = el('button', 'btn btn-sm cc-btn-outline px-3 flex-shrink-0', 'Invite');
                btn.type = 'button';
                btn.addEventListener('click', () => bridge && bridge.inviteContactBySms(c.phone, c.contactName || ''));

                row.appendChild(av);
                row.appendChild(info);
                row.appendChild(btn);
                invWrap.appendChild(row);
            });
        } else {
            invSec.classList.add('d-none');
        }
    }

    function renderPeopleAndApprovals() {
        const myUser = state.profile ? state.profile.username : '';
        const isAdmin = Boolean(state.profile && state.profile.role === 'admin');

        const pendingUsers = state.users.filter(u => u && u.status === 'pending');
        const approvedPeers = state.users.filter(u => u && u.status === 'approved' && u.username !== myUser);
        const declinedUsers = state.users.filter(u => u && u.status === 'rejected');

        const navBadge = document.getElementById('navPendingBadge');
        const alertBanner = document.getElementById('pendingAdminAlert');
        const alertText = document.getElementById('pendingAdminAlertText');
        if (isAdmin && pendingUsers.length > 0) {
            navBadge.textContent = String(pendingUsers.length);
            navBadge.classList.remove('d-none');
            alertText.textContent = pendingUsers.length + ' pending approval';
            alertBanner.classList.remove('d-none');
        } else {
            navBadge.classList.add('d-none');
            alertBanner.classList.add('d-none');
        }

        const adminSec = document.getElementById('adminApprovalsSection');
        const pendingWrap = document.getElementById('pendingUsersContainer');
        clearEl(pendingWrap);

        if (isAdmin && pendingUsers.length > 0) {
            adminSec.classList.remove('d-none');
            document.getElementById('pendingQueueCount').textContent = String(pendingUsers.length);

            pendingUsers.forEach(user => {
                const row = el('div', 'user-row pending-card flex-column align-items-stretch');
                const top = el('div', 'd-flex align-items-center gap-2');

                const av = el('div', 'avatar-circle sm');
                av.style.background = user.avatarColor || '#008069';
                av.textContent = getInitials(user.displayName || user.username);

                const info = el('div', 'flex-grow-1 min-w-0');
                info.appendChild(el('div', 'fw-bold text-truncate', user.displayName || user.username));
                const sub = user.phoneDisplay ? (user.phoneDisplay + ' · @' + user.username) : ('@' + user.username);
                info.appendChild(el('div', 'small text-muted-cc mono-text text-truncate', sub));

                top.appendChild(av);
                top.appendChild(info);

                const actions = el('div', 'd-flex gap-2 mt-2');
                const btnApprove = el('button', 'approval-btn-sm approval-btn-approve flex-grow-1', 'Approve');
                btnApprove.type = 'button';
                btnApprove.addEventListener('click', () => bridge && bridge.approveUser(user.username));

                const btnDecline = el('button', 'approval-btn-sm approval-btn-decline flex-grow-1', 'Decline');
                btnDecline.type = 'button';
                btnDecline.addEventListener('click', () => bridge && bridge.rejectUser(user.username));

                actions.appendChild(btnApprove);
                actions.appendChild(btnDecline);
                row.appendChild(top);
                row.appendChild(actions);
                pendingWrap.appendChild(row);
            });
        } else {
            adminSec.classList.add('d-none');
        }

        const container = document.getElementById('peopleListContainer');
        clearEl(container);

        if (approvedPeers.length === 0) {
            container.appendChild(el('div', 'text-center py-4 text-muted-cc small', 'No contacts yet'));
        } else {
            approvedPeers.forEach(user => {
                const row = el('div', 'user-row');

                const av = el('div', 'avatar-circle sm');
                av.style.background = user.avatarColor || '#008069';
                av.textContent = getInitials(user.displayName || user.username);

                const info = el('div', 'flex-grow-1 min-w-0');
                info.appendChild(el('div', 'fw-semibold text-truncate', user.displayName || user.username));
                const sub = user.phoneDisplay ? (user.phoneDisplay + ' · @' + user.username) : ('@' + user.username);
                info.appendChild(el('div', 'small text-muted-cc mono-text text-truncate', sub));

                const btnGroup = el('div', 'd-flex align-items-center gap-1 flex-shrink-0');
                const btnChat = el('button', 'btn btn-sm cc-btn-primary px-3', 'Chat');
                btnChat.type = 'button';
                btnChat.addEventListener('click', () => bridge && bridge.createDirectChat(user.username));
                btnGroup.appendChild(btnChat);

                if (isAdmin && user.role !== 'admin') {
                    const btnRevoke = el('button', 'icon-btn sm text-danger');
                    btnRevoke.type = 'button';
                    btnRevoke.title = 'Revoke';
                    btnRevoke.appendChild(icon('fa-solid fa-user-slash'));
                    btnRevoke.addEventListener('click', () => bridge && bridge.rejectUser(user.username));
                    btnGroup.appendChild(btnRevoke);
                }

                row.appendChild(av);
                row.appendChild(info);
                row.appendChild(btnGroup);
                container.appendChild(row);
            });
        }

        const decSec = document.getElementById('declinedUsersSection');
        const decWrap = document.getElementById('declinedUsersContainer');
        clearEl(decWrap);

        if (isAdmin && declinedUsers.length > 0) {
            decSec.classList.remove('d-none');
            declinedUsers.forEach(user => {
                const row = el('div', 'user-row');
                const av = el('div', 'avatar-circle sm');
                av.style.background = '#334155';
                av.textContent = getInitials(user.displayName || user.username);

                const info = el('div', 'flex-grow-1 min-w-0');
                info.appendChild(el('div', 'fw-semibold text-truncate', user.displayName || user.username));
                info.appendChild(el('div', 'small text-muted-cc mono-text', user.phoneDisplay || ('@' + user.username)));

                const btnApprove = el('button', 'approval-btn-sm approval-btn-approve flex-shrink-0', 'Approve');
                btnApprove.type = 'button';
                btnApprove.addEventListener('click', () => bridge && bridge.approveUser(user.username));

                row.appendChild(av);
                row.appendChild(info);
                row.appendChild(btnApprove);
                decWrap.appendChild(row);
            });
        } else {
            decSec.classList.add('d-none');
        }
    }

    function renderAccountCard() {
        if (!state.profile) return;
        const p = state.profile;
        const av = document.getElementById('accountAvatar');
        av.style.background = p.avatarColor || '#008069';
        av.textContent = getInitials(p.displayName || p.username);

        document.getElementById('accountName').textContent = p.displayName || p.username;
        document.getElementById('accountHandle').textContent = '@' + p.username;
        document.getElementById('accountPhone').textContent = p.phoneDisplay || '';
        document.getElementById('accountRolePill').textContent = p.role === 'admin' ? 'Admin' : 'Member';

        const nameEl = document.getElementById('profDisplayName');
        const phoneEl = document.getElementById('profPhone');
        if (document.activeElement !== nameEl) nameEl.value = p.displayName || '';
        if (document.activeElement !== phoneEl) phoneEl.value = p.phoneDisplay || p.phone || '';
    }

    // ==================== CONVERSATION ====================

    function openChat(chatId) {
        const chat = state.chats.find(c => c.id === chatId);
        if (!chat) return;

        state.activeChatId = chatId;
        state.replyTo = null;
        state.inChatSearch = '';
        document.getElementById('inChatSearchBar').classList.add('d-none');
        document.getElementById('inChatSearchInput').value = '';
        document.getElementById('inChatSearchCount').textContent = '';
        renderReplyBar();
        hideAttachTray();

        document.getElementById('appShell').classList.add('chat-open');
        document.getElementById('emptyChatState').classList.add('d-none');
        document.getElementById('activeChatView').classList.remove('d-none');

        const av = document.getElementById('chatHeaderAvatar');
        clearEl(av);
        av.style.background = chat.avatarColor || '#008069';
        if (chat.type === 'vault') av.appendChild(icon('fa-solid fa-bookmark'));
        else if (chat.type === 'group') av.appendChild(icon('fa-solid fa-users'));
        else av.textContent = getInitials(chat.title);

        document.getElementById('chatHeaderTitle').textContent = chat.title || 'Chat';
        const subEl = document.getElementById('chatHeaderSub');
        if (chat.type === 'vault') {
            subEl.textContent = 'Saved Messages';
        } else if (chat.type === 'group') {
            const count = Array.isArray(chat.members) ? chat.members.length : 1;
            subEl.textContent = count + ' members';
        } else {
            subEl.textContent = chat.peerPhone || ('@' + (chat.peerUsername || ''));
        }

        renderChatsList();
        renderMessages(chatId);

        if (bridge) bridge.setActiveChat(chatId);
    }

    function closeChatMobile() {
        document.getElementById('appShell').classList.remove('chat-open');
        if (window.innerWidth < 768) {
            state.activeChatId = null;
            if (bridge) bridge.setActiveChat('');
            renderChatsList();
        }
    }

    function renderMessages(chatId) {
        const list = document.getElementById('messagesList');
        clearEl(list);

        const msgs = state.messagesByChat[chatId] || [];
        const myUser = state.profile ? state.profile.username : '';
        const chat = state.chats.find(c => c.id === chatId);
        const isGroup = chat && chat.type === 'group';
        const q = state.inChatSearch.trim().toLowerCase();
        let matchCount = 0;

        const msgById = {};
        msgs.forEach(m => { msgById[m.id] = m; });

        msgs.forEach(msg => {
            const textStr = String(msg.text || '');
            const isMatch = q.length > 0 && textStr.toLowerCase().includes(q);
            if (q.length > 0 && !isMatch) return;
            if (isMatch) matchCount++;

            const isOut = msg.sender === myUser;
            const row = el('div', 'msg-row ' + (isOut ? 'out' : 'in') + (isMatch ? ' search-match' : ''));
            const bubble = el('div', 'msg-bubble');
            bubble.addEventListener('click', () => openMessageActions(msg));

            if (isGroup && !isOut) {
                bubble.appendChild(el('div', 'msg-sender', msg.senderName || msg.sender));
            }

            if (msg.replyToId && msgById[msg.replyToId]) {
                const orig = msgById[msg.replyToId];
                const quote = el('div', 'msg-reply-quote');
                quote.appendChild(el('div', 'msg-reply-sender', orig.senderName || orig.sender));
                quote.appendChild(el('div', 'msg-reply-snippet', orig.text || 'Media'));
                bubble.appendChild(quote);
            }

            if (msg.type === 'image' && msg.media) {
                bubble.appendChild(buildImageMediaNode(chatId, msg));
            } else if (msg.type === 'voice' && msg.media) {
                bubble.appendChild(buildVoiceMediaNode(chatId, msg));
            } else if (msg.type === 'file' && msg.media) {
                bubble.appendChild(buildFileMediaNode(chatId, msg));
            } else {
                bubble.appendChild(el('div', 'msg-text', textStr));
            }

            if (msg.reactions && typeof msg.reactions === 'object') {
                const vals = Object.values(msg.reactions);
                if (vals.length > 0) {
                    const counts = {};
                    vals.forEach(em => { counts[em] = (counts[em] || 0) + 1; });
                    const rWrap = el('div', 'msg-reactions');
                    Object.keys(counts).forEach(em => {
                        rWrap.appendChild(el('span', 'reaction-chip',
                            counts[em] > 1 ? (em + ' ' + counts[em]) : em));
                    });
                    bubble.appendChild(rWrap);
                }
            }

            const meta = el('div', 'msg-meta');
            if (msg.starred) meta.appendChild(icon('fa-solid fa-star text-warning'));
            meta.appendChild(el('span', '', formatTime(msg.timestamp)));
            if (isOut) {
                const st = msg.status || 'local_encrypted';
                if (st === 'sending') meta.appendChild(icon('fa-regular fa-clock'));
                else if (st === 'delivered') meta.appendChild(icon('fa-solid fa-check-double tick-delivered'));
                else if (st === 'failed') meta.appendChild(icon('fa-solid fa-circle-exclamation text-danger'));
                else meta.appendChild(icon('fa-solid fa-check'));
            }

            bubble.appendChild(meta);
            row.appendChild(bubble);
            list.appendChild(row);
        });

        if (q.length > 0) {
            document.getElementById('inChatSearchCount').textContent = String(matchCount);
        } else {
            document.getElementById('inChatSearchCount').textContent = '';
            const feed = document.getElementById('messagesFeed');
            feed.scrollTop = feed.scrollHeight;
        }
    }

    function buildImageMediaNode(chatId, msg) {
        const wrap = el('div', 'media-photo-wrap');
        const mediaId = msg.media.mediaId;
        const cached = state.mediaCache[mediaId];

        if (cached && cached.dataBase64) {
            const safeUri = buildSafeMediaDataUri(cached.mimeType || 'image/jpeg', cached.dataBase64);
            if (safeUri) {
                const img = document.createElement('img');
                img.className = 'media-photo-img';
                img.alt = 'Photo';
                img.src = safeUri;
                img.addEventListener('click', (ev) => {
                    ev.stopPropagation();
                    openLightbox(safeUri);
                });
                wrap.appendChild(img);
                return wrap;
            }
        }

        const ph = el('div', 'media-placeholder');
        ph.appendChild(icon('fa-solid fa-image fa-lg mb-1 d-block'));
        ph.appendChild(el('div', 'small', formatBytes(msg.media.sizeBytes)));
        ph.addEventListener('click', (ev) => {
            ev.stopPropagation();
            if (bridge) bridge.loadEncryptedMedia(chatId, mediaId);
        });
        wrap.appendChild(ph);
        if (bridge && mediaId) bridge.loadEncryptedMedia(chatId, mediaId);
        return wrap;
    }

    function buildVoiceMediaNode(chatId, msg) {
        const card = el('div', 'media-voice-card');
        const mediaId = msg.media.mediaId;
        const isPlaying = state.playingMediaId === mediaId;

        const playBtn = el('button', 'voice-play-btn');
        playBtn.type = 'button';
        playBtn.appendChild(icon(isPlaying ? 'fa-solid fa-pause' : 'fa-solid fa-play'));
        playBtn.addEventListener('click', (ev) => {
            ev.stopPropagation();
            playVoiceNote(chatId, mediaId);
        });

        const wave = el('div', 'voice-wave');
        [6, 14, 10, 18, 8, 20, 14, 9, 16, 12, 18, 7, 13, 10, 15, 8].forEach(h => {
            const bar = el('span', 'voice-bar-seg');
            bar.style.height = h + 'px';
            wave.appendChild(bar);
        });

        card.appendChild(playBtn);
        card.appendChild(wave);
        card.appendChild(el('span', 'mono-text small text-muted-cc', (msg.media.durationSec || 1) + 's'));
        return card;
    }

    function buildFileMediaNode(chatId, msg) {
        const card = el('div', 'media-file-card');
        card.appendChild(icon('fa-solid fa-file fa-lg text-emerald'));
        const info = el('div', 'min-w-0 flex-grow-1');
        info.appendChild(el('div', 'fw-semibold small text-truncate', msg.media.fileName || 'Document'));
        info.appendChild(el('div', 'small text-muted-cc', formatBytes(msg.media.sizeBytes)));
        card.appendChild(info);
        card.addEventListener('click', (ev) => {
            ev.stopPropagation();
            if (bridge) bridge.loadEncryptedMedia(chatId, msg.media.mediaId);
            showToast('File decrypted.', 'success');
        });
        return card;
    }

    function playVoiceNote(chatId, mediaId) {
        if (state.playingAudio) {
            state.playingAudio.pause();
            state.playingAudio = null;
            const prev = state.playingMediaId;
            state.playingMediaId = null;
            if (state.activeChatId) renderMessages(state.activeChatId);
            if (prev === mediaId) return;
        }
        const cached = state.mediaCache[mediaId];
        if (!cached || !cached.dataBase64) {
            if (bridge) bridge.loadEncryptedMedia(chatId, mediaId);
            return;
        }
        const safeUri = buildSafeMediaDataUri(cached.mimeType || 'audio/mp4', cached.dataBase64);
        if (!safeUri) return;

        const audio = new Audio(safeUri);
        state.playingAudio = audio;
        state.playingMediaId = mediaId;
        if (state.activeChatId) renderMessages(state.activeChatId);
        audio.onended = () => {
            state.playingAudio = null;
            state.playingMediaId = null;
            if (state.activeChatId) renderMessages(state.activeChatId);
        };
        audio.play().catch(() => {});
    }

    // ==================== INVITE LINK, QR, OPTIONS, STAR & FORWARD ====================

    function drawInviteQrMatrix(text) {
        const canvas = document.getElementById('inviteQrCanvas');
        if (!canvas || !text) return;
        if (window.CipherQr && typeof window.CipherQr.drawToCanvas === 'function') {
            window.CipherQr.drawToCanvas(canvas, text);
        }
    }

    function applyInviteBundleToUi(bundle, mode) {
        const appLink = (bundle && bundle.appLink) ? bundle.appLink : '';
        const downloadUrl = (bundle && bundle.downloadUrl) ? bundle.downloadUrl : appLink;
        const shareText = (bundle && bundle.shareText) ? bundle.shareText : downloadUrl;
        state.inviteShareText = shareText;

        const dlEl = document.getElementById('inviteDownloadUrlText');
        const appEl = document.getElementById('inviteLinkText');
        if (dlEl) dlEl.textContent = downloadUrl;
        if (appEl) appEl.textContent = appLink;
        document.getElementById('btnResetInviteModal').classList.toggle('d-none', mode !== 'group');

        // Encode download+invite URL in QR so both CipherChat scanner and phone cameras work
        drawInviteQrMatrix(downloadUrl || appLink);
    }

    function openInviteLinkModal(mode, chatId, initialTab) {
        if (!bridge) return;
        state.inviteModalMode = mode || 'personal';
        state.inviteModalChatId = chatId || null;

        let bundle = {};
        try {
            const raw = state.inviteModalMode === 'group'
                ? bridge.getGroupInviteBundle(chatId)
                : bridge.getPersonalInviteBundle();
            bundle = JSON.parse(raw || '{}');
        } catch (ignored) {}

        const titleEl = document.getElementById('inviteModalTitle');
        clearEl(titleEl);
        titleEl.appendChild(icon('fa-solid fa-qrcode text-emerald me-2'));
        titleEl.appendChild(document.createTextNode(
            state.inviteModalMode === 'group' ? 'Group QR & Invite' : 'QR & Invite'
        ));
        document.getElementById('tabQrMyCode').textContent =
            state.inviteModalMode === 'group' ? 'Group Code' : 'My Code';

        applyInviteBundleToUi(bundle, state.inviteModalMode);
        document.getElementById('inviteLinkModal').classList.remove('d-none');
        setQrModalTab(initialTab === 'scan' ? 'scan' : 'code');
    }

    function setQrModalTab(tab) {
        state.inviteModalTab = tab === 'scan' ? 'scan' : 'code';
        const isScan = state.inviteModalTab === 'scan';
        document.getElementById('tabQrMyCode').classList.toggle('active', !isScan);
        document.getElementById('tabQrScanCode').classList.toggle('active', isScan);
        document.getElementById('qrMyCodePanel').classList.toggle('d-none', isScan);
        document.getElementById('qrScanCodePanel').classList.toggle('d-none', !isScan);

        if (isScan) {
            requestQrCameraStart();
        } else {
            stopQrScanner();
        }
    }

    function setQrScannerOverlay(visible, message) {
        const ov = document.getElementById('qrScannerOverlay');
        const msgEl = document.getElementById('qrOverlayMsg');
        if (ov) ov.classList.toggle('d-none', !visible);
        if (msgEl && message) msgEl.textContent = message;
    }

    function setQrScannerStatus(text) {
        const elStatus = document.getElementById('qrScannerStatus');
        if (elStatus) elStatus.textContent = text;
    }

    function requestQrCameraStart() {
        stopQrScanner();
        setQrScannerOverlay(true, 'Starting camera...');
        setQrScannerStatus('Point camera at a CipherChat QR code');
        if (bridge && typeof bridge.requestQrCamera === 'function') {
            bridge.requestQrCamera();
        } else {
            startQrCameraStream();
        }
    }

    function startQrCameraStream() {
        if (state.inviteModalTab !== 'scan' ||
            document.getElementById('inviteLinkModal').classList.contains('d-none')) {
            return;
        }
        if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
            setQrScannerOverlay(true, 'Live camera unavailable. Use Scan from Gallery or paste a link.');
            return;
        }
        navigator.mediaDevices.getUserMedia({
            video: { facingMode: { ideal: 'environment' }, width: { ideal: 720 }, height: { ideal: 720 } },
            audio: false
        }).then((stream) => {
            if (state.inviteModalTab !== 'scan' ||
                document.getElementById('inviteLinkModal').classList.contains('d-none')) {
                stream.getTracks().forEach(t => t.stop());
                return;
            }
            state.qrStream = stream;
            const video = document.getElementById('qrVideo');
            video.srcObject = stream;
            video.play().catch(() => {});
            setQrScannerOverlay(false);
            setQrScannerStatus('Scanning for QR code...');
            startQrDecodeLoop();
        }).catch(() => {
            setQrScannerOverlay(true, 'Camera unavailable. Use Scan from Gallery or paste a link.');
        });
    }

    function stopQrScanner() {
        if (state.qrScanTimer) {
            clearInterval(state.qrScanTimer);
            state.qrScanTimer = null;
        }
        state.qrScanningBusy = false;
        if (state.qrStream) {
            state.qrStream.getTracks().forEach(t => t.stop());
            state.qrStream = null;
        }
        const video = document.getElementById('qrVideo');
        if (video) {
            video.pause();
            video.srcObject = null;
        }
    }

    function ensureBarcodeDetector() {
        if (state.qrDetector !== null) return state.qrDetector;
        if (typeof window.BarcodeDetector === 'function') {
            try {
                state.qrDetector = new window.BarcodeDetector({ formats: ['qr_code'] });
                return state.qrDetector;
            } catch (e) {
                state.qrDetector = false;
            }
        } else {
            state.qrDetector = false;
        }
        return state.qrDetector;
    }

    async function decodeQrFromCanvas(canvas, ctx) {
        const detector = ensureBarcodeDetector();
        if (detector) {
            try {
                const hits = await detector.detect(canvas);
                if (hits && hits.length > 0 && hits[0].rawValue) {
                    return hits[0].rawValue;
                }
            } catch (ignored) {}
        }
        if (typeof window.jsQR === 'function') {
            try {
                const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
                const code = window.jsQR(imgData.data, imgData.width, imgData.height, {
                    inversionAttempts: 'attemptBoth'
                });
                if (code && code.data) return code.data;
            } catch (ignored) {}
        }
        return null;
    }

    function startQrDecodeLoop() {
        if (state.qrScanTimer) clearInterval(state.qrScanTimer);
        const video = document.getElementById('qrVideo');
        const canvas = document.getElementById('qrDecodeCanvas');
        const ctx = canvas.getContext('2d', { willReadFrequently: true });

        state.qrScanTimer = setInterval(async () => {
            if (state.qrScanningBusy || !state.qrStream) return;
            if (!video || video.readyState < 2 || !video.videoWidth || !video.videoHeight) return;
            state.qrScanningBusy = true;
            try {
                const maxSide = 640;
                const scale = Math.min(1, maxSide / Math.max(video.videoWidth, video.videoHeight));
                canvas.width = Math.max(1, Math.round(video.videoWidth * scale));
                canvas.height = Math.max(1, Math.round(video.videoHeight * scale));
                ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
                const found = await decodeQrFromCanvas(canvas, ctx);
                if (found) {
                    handleQrDecoded(found);
                }
            } finally {
                state.qrScanningBusy = false;
            }
        }, 220);
    }

    function handleQrDecoded(rawText) {
        const cleaned = String(rawText || '').trim();
        if (!cleaned) return;
        stopQrScanner();
        document.getElementById('inviteLinkModal').classList.add('d-none');
        showToast('QR code detected. Adding contact...', 'success');
        if (bridge) bridge.openInviteLink(cleaned);
    }

    function handlePickedQrImageBase64(b64) {
        const uri = buildSafeMediaDataUri('image/jpeg', b64);
        if (!uri) {
            showToast('Could not read selected image.', 'error');
            return;
        }
        const img = new Image();
        img.onload = async () => {
            const canvas = document.getElementById('qrDecodeCanvas');
            const ctx = canvas.getContext('2d', { willReadFrequently: true });
            const maxSide = 960;
            const scale = Math.min(1, maxSide / Math.max(img.width || 1, img.height || 1));
            canvas.width = Math.max(1, Math.round(img.width * scale));
            canvas.height = Math.max(1, Math.round(img.height * scale));
            ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
            const found = await decodeQrFromCanvas(canvas, ctx);
            if (found) {
                handleQrDecoded(found);
            } else {
                showToast('No QR code found in image.', 'warning');
            }
        };
        img.onerror = () => showToast('Could not decode image.', 'error');
        img.src = uri;
    }

    function openChatOptionsSheet() {
        const chat = state.chats.find(c => c.id === state.activeChatId);
        if (!chat) return;
        document.getElementById('optPinLabel').textContent = chat.pinned ? 'Unpin Chat' : 'Pin Chat';
        document.getElementById('optMuteLabel').textContent = chat.muted ? 'Unmute Chat' : 'Mute Chat';
        document.getElementById('optGroupInvite').classList.toggle('d-none', chat.type !== 'group');
        document.getElementById('optDeleteChat').classList.toggle('d-none', chat.type === 'vault');
        document.getElementById('chatOptionsSheet').classList.remove('d-none');
    }

    function openForwardModal() {
        const list = document.getElementById('forwardList');
        clearEl(list);
        state.chats.forEach(c => {
            const row = el('div', 'user-row');
            row.style.cursor = 'pointer';
            const av = el('div', 'avatar-circle sm');
            av.style.background = c.avatarColor || '#008069';
            av.textContent = getInitials(c.title);
            const name = el('div', 'fw-semibold text-truncate flex-grow-1', c.title || 'Chat');
            row.appendChild(av);
            row.appendChild(name);
            row.addEventListener('click', () => {
                if (state.selectedMessage && state.activeChatId && bridge) {
                    bridge.forwardMessage(state.activeChatId, state.selectedMessage.id, c.id);
                }
                document.getElementById('forwardModal').classList.add('d-none');
            });
            list.appendChild(row);
        });
        document.getElementById('forwardModal').classList.remove('d-none');
    }

    function openStarredModal() {
        if (!bridge) return;
        const list = document.getElementById('starredList');
        clearEl(list);
        let items = [];
        try { items = JSON.parse(bridge.getStarredMessages()); } catch (e) {}

        if (!items || items.length === 0) {
            list.appendChild(el('div', 'text-center py-4 text-muted-cc small', 'No starred messages'));
        } else {
            items.forEach(item => {
                const card = el('div', 'starred-item');
                const top = el('div', 'd-flex justify-content-between small mb-1');
                top.appendChild(el('span', 'fw-bold text-emerald', item.chatTitle || 'Chat'));
                top.appendChild(el('span', 'text-muted-cc', formatTime(item.timestamp)));
                card.appendChild(top);
                card.appendChild(el('div', 'small', item.text || 'Media'));
                card.addEventListener('click', () => {
                    document.getElementById('starredModal').classList.add('d-none');
                    if (item.chatId) {
                        switchTab('tabChats');
                        openChat(item.chatId);
                    }
                });
                list.appendChild(card);
            });
        }
        document.getElementById('starredModal').classList.remove('d-none');
    }

    // ==================== MODALS & COMPOSER ====================

    function openSafetyModal(chatId) {
        if (!bridge) return;
        try {
            const info = JSON.parse(bridge.getSafetyInfo(chatId || ''));
            document.getElementById('safetyMyKeyId').textContent = '#' + (info.myShortKeyId || '');
            document.getElementById('safetyPeerKeyId').textContent = '#' + (info.peerShortKeyId || '');
            document.getElementById('safetyModalGrid').textContent = info.safetyNumber || '';
            document.getElementById('safetyModal').classList.remove('d-none');
        } catch (ignored) {}
    }

    function openCipherInspector(msg) {
        const cp = msg.cipherPreview || {};
        document.getElementById('inspAlg').textContent = cp.alg || 'AES-256-GCM';
        document.getElementById('inspIv').textContent = cp.iv || '—';
        document.getElementById('inspCt').textContent = cp.ct || '—';
        document.getElementById('cipherModal').classList.remove('d-none');
    }

    function openMessageActions(msg) {
        state.selectedMessage = msg;
        document.getElementById('actStarLabel').textContent = msg.starred ? 'Unstar' : 'Star';
        document.getElementById('msgActionSheet').classList.remove('d-none');
    }

    function openLightbox(uri) {
        document.getElementById('lightboxImg').src = uri;
        document.getElementById('imageLightbox').classList.remove('d-none');
    }

    function closeAllModals() {
        stopQrScanner();
        let closed = false;
        document.querySelectorAll('.cc-modal-backdrop').forEach(m => {
            if (!m.classList.contains('d-none')) {
                m.classList.add('d-none');
                closed = true;
            }
        });
        return closed;
    }

    function renderReplyBar() {
        const bar = document.getElementById('replyBar');
        if (!state.replyTo) {
            bar.classList.add('d-none');
            return;
        }
        document.getElementById('replyBarSender').textContent = state.replyTo.senderName || state.replyTo.sender;
        document.getElementById('replyBarText').textContent = state.replyTo.text || 'Media';
        bar.classList.remove('d-none');
    }

    function hideAttachTray() {
        document.getElementById('attachTray').classList.add('d-none');
    }

    function updateMicOrSendButton() {
        const hasText = document.getElementById('messageInput').value.trim().length > 0;
        document.getElementById('micOrSendIcon').className = hasText ? 'fa-solid fa-paper-plane' : 'fa-solid fa-microphone';
    }

    function sendCurrentText() {
        const input = document.getElementById('messageInput');
        const text = input.value.trim();
        if (!text || !state.activeChatId || !bridge) return;

        const replyId = state.replyTo ? state.replyTo.id : '';
        input.value = '';
        input.style.height = 'auto';
        state.replyTo = null;
        renderReplyBar();
        updateMicOrSendButton();

        bridge.sendTextMessage(state.activeChatId, text, replyId);
    }

    function setVoiceUi(isRec) {
        state.recording = isRec;
        const vBar = document.getElementById('voiceBar');
        const cBar = document.getElementById('composerBar');
        if (isRec) {
            hideAttachTray();
            cBar.classList.add('d-none');
            vBar.classList.remove('d-none');
            state.recSeconds = 0;
            document.getElementById('voiceTimer').textContent = '0:00';
            if (state.recTimer) clearInterval(state.recTimer);
            state.recTimer = setInterval(() => {
                state.recSeconds++;
                const m = Math.floor(state.recSeconds / 60);
                const s = state.recSeconds % 60;
                document.getElementById('voiceTimer').textContent = m + ':' + (s < 10 ? '0' : '') + s;
            }, 1000);
        } else {
            vBar.classList.add('d-none');
            cBar.classList.remove('d-none');
            if (state.recTimer) {
                clearInterval(state.recTimer);
                state.recTimer = null;
            }
        }
    }

    function updatePasswordStrength(pw) {
        const bar = document.getElementById('pwStrengthBar');
        let score = 0;
        if (pw.length >= 8) score += 35;
        if (pw.length >= 12) score += 20;
        if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score += 20;
        if (/[0-9]/.test(pw)) score += 12;
        if (/[^A-Za-z0-9]/.test(pw)) score += 13;
        bar.style.width = Math.min(score, 100) + '%';
        bar.style.background = score >= 75 ? '#25D366' : (score >= 45 ? '#F59E0B' : '#EF4444');
    }

    function switchTab(tabId) {
        state.activeTab = tabId;
        document.querySelectorAll('.tab-panel').forEach(p => p.classList.toggle('active', p.id === tabId));
        document.querySelectorAll('.nav-tab').forEach(btn => btn.classList.toggle('active', btn.dataset.tab === tabId));
    }

    // ==================== EVENTS ====================

    function bindEvents() {
        document.querySelectorAll('.auth-switch-btn').forEach(btn => {
            btn.addEventListener('click', () => setAuthMode(btn.dataset.mode));
        });

        document.querySelectorAll('[data-toggle-pw]').forEach(btn => {
            btn.addEventListener('click', () => {
                const input = document.getElementById(btn.dataset.togglePw);
                if (!input) return;
                const isPw = input.type === 'password';
                input.type = isPw ? 'text' : 'password';
                const ico = btn.querySelector('i');
                if (ico) ico.className = isPw ? 'fa-regular fa-eye-slash' : 'fa-regular fa-eye';
            });
        });

        document.getElementById('signupPassword').addEventListener('input', (e) => {
            updatePasswordStrength(e.target.value || '');
        });

        document.getElementById('loginForm').addEventListener('submit', (e) => {
            e.preventDefault();
            const identifier = document.getElementById('loginUsername').value.trim();
            const password = document.getElementById('loginPassword').value;
            if (!identifier || !password) {
                showToast('Enter phone or username and password.', 'warning');
                return;
            }
            if (bridge) bridge.login(identifier, password);
        });

        document.getElementById('signupForm').addEventListener('submit', (e) => {
            e.preventDefault();
            const phone = document.getElementById('signupPhone').value.trim();
            const username = document.getElementById('signupUsername').value.trim();
            const displayName = document.getElementById('signupDisplayName').value.trim();
            const password = document.getElementById('signupPassword').value;
            const confirm = document.getElementById('signupPasswordConfirm').value;

            if (phone.replace(/[^0-9]/g, '').length < 7) {
                showToast('Enter a valid phone number.', 'warning');
                return;
            }
            if (username.length < 3) {
                showToast('Username must be at least 3 characters.', 'warning');
                return;
            }
            if (password.length < 8) {
                showToast('Password must be at least 8 characters.', 'warning');
                return;
            }
            if (password !== confirm) {
                showToast('Passwords do not match.', 'error');
                return;
            }
            if (bridge) {
                bridge.signup(username, displayName || username, password, phone, '');
                document.getElementById('signupPassword').value = '';
                document.getElementById('signupPasswordConfirm').value = '';
                updatePasswordStrength('');
            }
        });

        document.getElementById('btnCheckApproval').addEventListener('click', () => bridge && bridge.checkApprovalStatus());
        document.getElementById('btnWaitLogout').addEventListener('click', () => bridge && bridge.logout());

        document.querySelectorAll('.nav-tab').forEach(btn => {
            btn.addEventListener('click', () => switchTab(btn.dataset.tab));
        });

        document.getElementById('btnToggleTheme').addEventListener('click', () => {
            applyTheme(state.theme === 'oled' ? 'light' : 'oled', true);
        });
        document.getElementById('btnSettingsTheme').addEventListener('click', () => {
            applyTheme(state.theme === 'oled' ? 'light' : 'oled', true);
        });

        document.getElementById('btnHeaderInvite').addEventListener('click', () => openInviteLinkModal('personal', null, 'code'));
        document.getElementById('btnMyInviteLink').addEventListener('click', () => openInviteLinkModal('personal', null, 'code'));
        document.getElementById('btnSettingsInviteLink').addEventListener('click', () => openInviteLinkModal('personal', null, 'code'));
        document.getElementById('btnSettingsQrBadge').addEventListener('click', () => openInviteLinkModal('personal', null, 'code'));
        document.getElementById('btnScanQrChip').addEventListener('click', () => openInviteLinkModal('personal', null, 'scan'));
        document.getElementById('btnSettingsScanQr').addEventListener('click', () => openInviteLinkModal('personal', null, 'scan'));
        document.getElementById('btnStarredMessages').addEventListener('click', openStarredModal);

        document.querySelectorAll('#qrModeTabs [data-qr-tab]').forEach(btn => {
            btn.addEventListener('click', () => setQrModalTab(btn.dataset.qrTab));
        });

        document.getElementById('btnRetryQrCamera').addEventListener('click', requestQrCameraStart);
        document.getElementById('btnScanQrGallery').addEventListener('click', () => {
            if (bridge && typeof bridge.pickQrImageFromGallery === 'function') {
                bridge.pickQrImageFromGallery();
            }
        });

        document.getElementById('btnSyncContacts').addEventListener('click', () => {
            if (bridge) bridge.syncDeviceContacts();
        });
        document.getElementById('btnSettingsSyncContacts').addEventListener('click', () => {
            switchTab('tabPeople');
            if (bridge) bridge.syncDeviceContacts();
        });

        document.getElementById('joinLinkForm').addEventListener('submit', (e) => {
            e.preventDefault();
            const val = document.getElementById('joinLinkInput').value.trim();
            if (!val) return;
            document.getElementById('joinLinkInput').value = '';
            stopQrScanner();
            document.getElementById('inviteLinkModal').classList.add('d-none');
            if (bridge) bridge.openInviteLink(val);
        });

        document.getElementById('btnShareInviteModal').addEventListener('click', () => {
            if (!bridge) return;
            if (state.inviteModalMode === 'group' && state.inviteModalChatId) {
                bridge.shareGroupInviteLink(state.inviteModalChatId);
            } else {
                bridge.sharePersonalInviteLink();
            }
        });

        document.getElementById('btnCopyInviteModal').addEventListener('click', () => {
            const textToCopy = state.inviteShareText || document.getElementById('inviteDownloadUrlText').textContent;
            if (bridge && textToCopy) bridge.copyToClipboard(textToCopy);
        });

        document.getElementById('btnResetInviteModal').addEventListener('click', () => {
            if (bridge && state.inviteModalMode === 'group' && state.inviteModalChatId) {
                const raw = bridge.resetGroupInviteLink(state.inviteModalChatId);
                if (raw) {
                    try {
                        applyInviteBundleToUi(JSON.parse(raw), 'group');
                    } catch (ignored) {}
                }
            }
        });

        document.getElementById('btnSyncNow').addEventListener('click', (e) => {
            const ico = e.currentTarget.querySelector('i');
            ico.classList.add('spin-anim');
            setTimeout(() => ico.classList.remove('spin-anim'), 900);
            if (bridge) bridge.refreshCloudNow();
        });

        document.getElementById('fabNewChat').addEventListener('click', () => switchTab('tabPeople'));
        document.getElementById('btnReviewPendingBanner').addEventListener('click', () => switchTab('tabPeople'));
        document.getElementById('btnLogoutSettings').addEventListener('click', () => bridge && bridge.logout());
        document.getElementById('btnViewMyKey').addEventListener('click', () => openSafetyModal(''));

        const searchInput = document.getElementById('chatSearchInput');
        const searchClear = document.getElementById('chatSearchClear');
        searchInput.addEventListener('input', () => {
            state.chatSearch = searchInput.value;
            searchClear.classList.toggle('d-none', !state.chatSearch);
            renderChatsList();
        });
        searchClear.addEventListener('click', () => {
            searchInput.value = '';
            state.chatSearch = '';
            searchClear.classList.add('d-none');
            renderChatsList();
        });

        document.querySelectorAll('#chatFilterPills .filter-pill').forEach(pill => {
            pill.addEventListener('click', () => {
                document.querySelectorAll('#chatFilterPills .filter-pill').forEach(p => p.classList.remove('active'));
                pill.classList.add('active');
                state.chatFilter = pill.dataset.filter || 'all';
                renderChatsList();
            });
        });

        document.getElementById('btnDirectLookup').addEventListener('click', () => {
            const val = document.getElementById('directLookupInput').value.trim();
            if (!val) return;
            if (bridge) bridge.createDirectChat(val);
        });

        document.getElementById('btnCreateGroupModal').addEventListener('click', () => {
            document.getElementById('groupModal').classList.remove('d-none');
        });

        document.getElementById('createGroupForm').addEventListener('submit', (e) => {
            e.preventDefault();
            const gName = document.getElementById('groupNameInput').value.trim();
            const members = document.getElementById('groupMembersInput').value.trim();
            if (bridge) bridge.createGroupChat(gName, members);
            document.getElementById('groupNameInput').value = '';
            document.getElementById('groupMembersInput').value = '';
            document.getElementById('groupModal').classList.add('d-none');
        });

        document.getElementById('profileUpdateForm').addEventListener('submit', (e) => {
            e.preventDefault();
            if (!state.profile || !bridge) return;
            const dName = document.getElementById('profDisplayName').value.trim();
            const phone = document.getElementById('profPhone').value.trim();
            bridge.updateProfile(dName, phone);
        });

        document.getElementById('btnBackToChats').addEventListener('click', closeChatMobile);
        document.getElementById('chatHeaderInfoTap').addEventListener('click', () => openSafetyModal(state.activeChatId));
        document.getElementById('btnChatMore').addEventListener('click', openChatOptionsSheet);

        // In-Chat Search
        document.getElementById('btnChatSearchToggle').addEventListener('click', () => {
            const bar = document.getElementById('inChatSearchBar');
            const open = bar.classList.toggle('d-none');
            if (!open) {
                document.getElementById('inChatSearchInput').focus();
            } else {
                state.inChatSearch = '';
                document.getElementById('inChatSearchInput').value = '';
                if (state.activeChatId) renderMessages(state.activeChatId);
            }
        });
        document.getElementById('btnCloseInChatSearch').addEventListener('click', () => {
            document.getElementById('inChatSearchBar').classList.add('d-none');
            document.getElementById('inChatSearchInput').value = '';
            state.inChatSearch = '';
            if (state.activeChatId) renderMessages(state.activeChatId);
        });
        document.getElementById('inChatSearchInput').addEventListener('input', (e) => {
            state.inChatSearch = e.target.value || '';
            if (state.activeChatId) renderMessages(state.activeChatId);
        });

        // Chat Options Actions
        document.getElementById('optPinChat').addEventListener('click', () => {
            document.getElementById('chatOptionsSheet').classList.add('d-none');
            if (state.activeChatId && bridge) bridge.togglePinChat(state.activeChatId);
        });
        document.getElementById('optMuteChat').addEventListener('click', () => {
            document.getElementById('chatOptionsSheet').classList.add('d-none');
            if (state.activeChatId && bridge) bridge.toggleMuteChat(state.activeChatId);
        });
        document.getElementById('optGroupInvite').addEventListener('click', () => {
            document.getElementById('chatOptionsSheet').classList.add('d-none');
            if (state.activeChatId) openInviteLinkModal('group', state.activeChatId);
        });
        document.getElementById('optVerifySafety').addEventListener('click', () => {
            document.getElementById('chatOptionsSheet').classList.add('d-none');
            openSafetyModal(state.activeChatId);
        });
        document.getElementById('optRefreshChat').addEventListener('click', () => {
            document.getElementById('chatOptionsSheet').classList.add('d-none');
            if (bridge) bridge.refreshCloudNow();
        });
        document.getElementById('optClearChat').addEventListener('click', () => {
            document.getElementById('chatOptionsSheet').classList.add('d-none');
            if (state.activeChatId && bridge) bridge.clearChatMessages(state.activeChatId);
        });
        document.getElementById('optDeleteChat').addEventListener('click', () => {
            document.getElementById('chatOptionsSheet').classList.add('d-none');
            if (state.activeChatId && bridge) bridge.deleteChat(state.activeChatId);
        });

        const msgInput = document.getElementById('messageInput');
        msgInput.addEventListener('input', () => {
            msgInput.style.height = 'auto';
            msgInput.style.height = Math.min(msgInput.scrollHeight, 110) + 'px';
            updateMicOrSendButton();
        });
        msgInput.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' && !e.shiftKey && window.innerWidth >= 768) {
                e.preventDefault();
                sendCurrentText();
            }
        });

        document.getElementById('btnMicOrSend').addEventListener('click', () => {
            if (msgInput.value.trim().length > 0) sendCurrentText();
            else if (state.activeChatId && bridge) bridge.startVoiceRecording(state.activeChatId);
        });

        document.getElementById('btnVoiceCancel').addEventListener('click', () => bridge && bridge.stopVoiceRecording(false));
        document.getElementById('btnVoiceSend').addEventListener('click', () => bridge && bridge.stopVoiceRecording(true));

        document.getElementById('btnToggleAttach').addEventListener('click', () => {
            document.getElementById('attachTray').classList.toggle('d-none');
        });
        document.getElementById('btnAttachPhoto').addEventListener('click', () => {
            hideAttachTray();
            if (state.activeChatId && bridge) bridge.pickImage(state.activeChatId);
        });
        document.getElementById('btnAttachFile').addEventListener('click', () => {
            hideAttachTray();
            if (state.activeChatId && bridge) bridge.pickDocument(state.activeChatId);
        });
        document.getElementById('btnCancelReply').addEventListener('click', () => {
            state.replyTo = null;
            renderReplyBar();
        });

        document.querySelectorAll('.modal-close-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                const target = btn.dataset.close;
                if (target === 'inviteLinkModal') stopQrScanner();
                if (target) document.getElementById(target).classList.add('d-none');
            });
        });
        document.querySelectorAll('.cc-modal-backdrop').forEach(backdrop => {
            backdrop.addEventListener('click', (e) => {
                if (e.target === backdrop) {
                    if (backdrop.id === 'inviteLinkModal') stopQrScanner();
                    backdrop.classList.add('d-none');
                }
            });
        });

        document.getElementById('btnCopySafetyNumber').addEventListener('click', () => {
            if (bridge) bridge.copyToClipboard(document.getElementById('safetyModalGrid').textContent);
        });

        document.querySelectorAll('#reactionStrip .react-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                if (state.selectedMessage && state.activeChatId && bridge) {
                    bridge.toggleReaction(state.activeChatId, state.selectedMessage.id, btn.dataset.emoji);
                }
                document.getElementById('msgActionSheet').classList.add('d-none');
            });
        });

        document.getElementById('actReplyBtn').addEventListener('click', () => {
            if (state.selectedMessage) {
                state.replyTo = state.selectedMessage;
                renderReplyBar();
                document.getElementById('messageInput').focus();
            }
            document.getElementById('msgActionSheet').classList.add('d-none');
        });

        document.getElementById('actStarBtn').addEventListener('click', () => {
            if (state.selectedMessage && state.activeChatId && bridge) {
                bridge.toggleStarMessage(state.activeChatId, state.selectedMessage.id);
            }
            document.getElementById('msgActionSheet').classList.add('d-none');
        });

        document.getElementById('actForwardBtn').addEventListener('click', () => {
            document.getElementById('msgActionSheet').classList.add('d-none');
            if (state.selectedMessage) openForwardModal();
        });

        document.getElementById('actCopyBtn').addEventListener('click', () => {
            if (state.selectedMessage && bridge) bridge.copyToClipboard(state.selectedMessage.text || '');
            document.getElementById('msgActionSheet').classList.add('d-none');
        });

        document.getElementById('actInspectBtn').addEventListener('click', () => {
            document.getElementById('msgActionSheet').classList.add('d-none');
            if (state.selectedMessage) openCipherInspector(state.selectedMessage);
        });
    }

    // ==================== NATIVE BRIDGE EVENTS ====================

    window.CipherApp = {
        onNativeEvent: function (eventName, rawJson) {
            let data = null;
            try { data = JSON.parse(rawJson); } catch (e) { return; }

            switch (eventName) {
                case 'authStateChanged':
                    document.getElementById('loginPassword').value = '';
                    applyBootstrapSnapshot(data);
                    break;
                case 'profileUpdated':
                    state.profile = data;
                    renderAccountCard();
                    break;
                case 'chatsUpdated':
                    state.chats = Array.isArray(data) ? data : [];
                    renderChatsList();
                    if (window.innerWidth >= 768 && !state.activeChatId && state.chats.length > 0) {
                        openChat(state.chats[0].id);
                    }
                    break;
                case 'chatDeleted':
                    state.activeChatId = null;
                    document.getElementById('appShell').classList.remove('chat-open');
                    document.getElementById('activeChatView').classList.add('d-none');
                    document.getElementById('emptyChatState').classList.remove('d-none');
                    break;
                case 'usersUpdated':
                    state.users = Array.isArray(data) ? data : [];
                    renderPeopleAndApprovals();
                    break;
                case 'contactsSynced':
                    state.deviceContactsOnApp = (data && Array.isArray(data.onApp)) ? data.onApp : [];
                    state.deviceContactsInvitable = (data && Array.isArray(data.invitable)) ? data.invitable : [];
                    renderDeviceContacts();
                    break;
                case 'messagesUpdated':
                    if (data && data.chatId) {
                        state.messagesByChat[data.chatId] = Array.isArray(data.messages) ? data.messages : [];
                        if (data.chatId === state.activeChatId) renderMessages(data.chatId);
                    }
                    break;
                case 'openChat':
                    if (data && data.chatId) {
                        switchTab('tabChats');
                        openChat(data.chatId);
                    }
                    break;
                case 'mediaLoaded':
                    if (data && data.mediaId) {
                        state.mediaCache[data.mediaId] = data;
                        if (data.chatId && data.chatId === state.activeChatId) renderMessages(data.chatId);
                    }
                    break;
                case 'githubStatus':
                    state.github = data || state.github;
                    renderGitHubStatus();
                    break;
                case 'voiceState':
                    setVoiceUi(Boolean(data && data.recording));
                    if (data && data.message) showToast(data.message, data.recording ? 'info' : 'warning');
                    break;
                case 'qrCameraPermission':
                    if (data && data.granted) {
                        startQrCameraStream();
                    } else {
                        setQrScannerOverlay(true, 'Camera permission denied. Use Scan from Gallery or paste a link.');
                    }
                    break;
                case 'qrImagePicked':
                    if (data && data.dataBase64) {
                        handlePickedQrImageBase64(data.dataBase64);
                    }
                    break;
                case 'toast':
                    if (data && data.message) showToast(data.message, data.level || 'info');
                    break;
            }
        },

        handleBack: function () {
            if (closeAllModals()) return true;
            if (!document.getElementById('inChatSearchBar').classList.contains('d-none')) {
                document.getElementById('inChatSearchBar').classList.add('d-none');
                state.inChatSearch = '';
                if (state.activeChatId) renderMessages(state.activeChatId);
                return true;
            }
            if (!document.getElementById('attachTray').classList.contains('d-none')) {
                hideAttachTray();
                return true;
            }
            if (state.recording && bridge) {
                bridge.stopVoiceRecording(false);
                return true;
            }
            if (window.innerWidth < 768 && document.getElementById('appShell').classList.contains('chat-open')) {
                closeChatMobile();
                return true;
            }
            if (state.profile && state.profile.status === 'approved' && state.activeTab !== 'tabChats') {
                switchTab('tabChats');
                return true;
            }
            return false;
        }
    };

    document.addEventListener('visibilitychange', () => {
        if (document.hidden) stopQrScanner();
    });
    document.addEventListener('DOMContentLoaded', init);
})();
