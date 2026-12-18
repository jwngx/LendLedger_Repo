/* LendLedger Frontend Application (Strict CSP & Safe DOM rendering, zero innerHTML XSS) */
"use strict";

const state = {
  user: null,
  csrfToken: document.querySelector('meta[name="csrf-token"]')?.content || "",
  view: "all",
  searchQuery: "",
  loans: [],
  summary: null,
  activeLoan: null,
  notifications: [],
  unreadCount: 0,
  lastSeenNotifId: 0,
  deleteArmedId: null,
  pollTimer: null,
};

const CURRENCY_SYMBOLS = { INR: "₹", USD: "$", EUR: "€", GBP: "£" };

function fmtMoney(cents, currency = "INR") {
  const sym = CURRENCY_SYMBOLS[currency] || `${currency} `;
  return `${sym}${(Number(cents || 0) / 100).toLocaleString(undefined, {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  })}`;
}

function fmtCurrencyMap(map) {
  const entries = Object.entries(map || {}).filter(([, val]) => val > 0);
  if (entries.length === 0) return fmtMoney(0, "INR");
  return entries.map(([cur, val]) => fmtMoney(val, cur)).join(" + ");
}

function todayISO(offsetDays = 0) {
  const d = new Date();
  d.setDate(d.getDate() + offsetDays);
  const year = d.getFullYear();
  const month = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${year}-${month}-${day}`;
}

function relativeDueText(loan) {
  if (loan.status === "paid") return "Settled";
  const d = loan.days_until_due;
  if (d < 0) return `${Math.abs(d)} day${Math.abs(d) === 1 ? "" : "s"} overdue`;
  if (d === 0) return "Due today";
  if (d === 1) return "Due tomorrow";
  return `Due in ${d} days`;
}

function showToast(message, type = "info") {
  const stack = document.getElementById("toast-stack");
  const item = document.createElement("div");
  item.className = `toast ${type}`;
  item.textContent = message;
  stack.appendChild(item);
  setTimeout(() => item.remove(), 4200);
}

function setFormError(elId, msg) {
  const el = document.getElementById(elId);
  if (!el) return;
  if (!msg) {
    el.textContent = "";
    el.classList.add("hidden");
  } else {
    el.textContent = msg;
    el.classList.remove("hidden");
  }
}

async function apiFetch(url, options = {}) {
  const method = (options.method || "GET").toUpperCase();
  const headers = new Headers(options.headers || {});
  if (method !== "GET" && method !== "HEAD") {
    headers.set("X-CSRF-Token", state.csrfToken);
    if (options.body && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
  }

  const res = await fetch(url, {
    credentials: "same-origin",
    ...options,
    method,
    headers,
  });

  let data = {};
  try {
    data = await res.json();
  } catch {
    data = {};
  }

  if (data.csrf_token) {
    state.csrfToken = data.csrf_token;
  }

  if (!res.ok) {
    if (res.status === 401 && state.user) {
      state.user = null;
      stopPolling();
      renderShell();
    }
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

function initTheme() {
  const saved = localStorage.getItem("lendledger_theme") || "dark";
  document.documentElement.setAttribute("data-theme", saved);
}

function toggleTheme() {
  const current = document.documentElement.getAttribute("data-theme") || "dark";
  const next = current === "dark" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", next);
  localStorage.setItem("lendledger_theme", next);
}

function renderShell() {
  const authView = document.getElementById("auth-view");
  const appView = document.getElementById("app-view");
  if (state.user) {
    authView.classList.add("hidden");
    appView.classList.remove("hidden");
    document.getElementById("user-tag-badge").textContent = `@${state.user.username}`;
    document.getElementById("profile-name").textContent = state.user.display_name;
    document.getElementById("profile-tag").textContent = `@${state.user.username}`;
    document.getElementById("profile-email").textContent = state.user.email;
  } else {
    appView.classList.add("hidden");
    authView.classList.remove("hidden");
  }
}

function renderSummary() {
  const s = state.summary;
  if (!s) return;
  document.getElementById("stat-lent-outstanding").textContent = fmtCurrencyMap(
    s.lent_outstanding_by_currency
  );
  document.getElementById("stat-lent-meta").textContent = `${s.active_lent_count} active loan${
    s.active_lent_count === 1 ? "" : "s"
  } lent`;

  document.getElementById("stat-lent-repaid").textContent = fmtCurrencyMap(
    s.lent_repaid_by_currency
  );
  document.getElementById("stat-settled-meta").textContent = `${s.settled_count} settled loan${
    s.settled_count === 1 ? "" : "s"
  }`;

  document.getElementById("stat-borrowed-outstanding").textContent = fmtCurrencyMap(
    s.borrowed_outstanding_by_currency
  );
  document.getElementById("stat-borrowed-meta").textContent = `${s.active_borrowed_count} active borrowed`;

  const totalOut = Object.values(s.lent_outstanding_by_currency || {}).reduce((a, b) => a + b, 0);
  const totalRep = Object.values(s.lent_repaid_by_currency || {}).reduce((a, b) => a + b, 0);
  const denom = totalOut + totalRep;
  const pct = denom > 0 ? Math.round((totalRep / denom) * 100) : 0;

  const circumference = 213.6;
  const ring = document.getElementById("ring-progress");
  ring.style.strokeDashoffset = String(circumference - (circumference * pct) / 100);
  document.getElementById("ring-percent").textContent = `${pct}%`;

  const overdueEl = document.getElementById("stat-overdue-pill");
  if (s.overdue_count > 0) {
    overdueEl.textContent = `${s.overdue_count} overdue`;
    overdueEl.className = "overdue-status text-rose";
  } else {
    overdueEl.textContent = "All on track";
    overdueEl.className = "overdue-status text-emerald";
  }
}

function makePill(text, cls) {
  const span = document.createElement("span");
  span.className = `pill ${cls}`;
  span.textContent = text;
  return span;
}

function renderLoans() {
  const grid = document.getElementById("loans-grid");
  const empty = document.getElementById("empty-state");
  grid.replaceChildren();

  if (!state.loans.length) {
    empty.classList.remove("hidden");
    return;
  }
  empty.classList.add("hidden");

  for (const loan of state.loans) {
    const card = document.createElement("article");
    card.className = "loan-card glass-panel";

    const top = document.createElement("div");
    top.className = "loan-card-top";

    const leftBadges = document.createElement("div");
    leftBadges.className = "inline-actions";
    leftBadges.appendChild(
      makePill(
        loan.role === "lender" ? "Lent" : "Borrowed",
        loan.role === "lender" ? "pill-lender" : "pill-borrower"
      )
    );
    leftBadges.appendChild(makePill(loan.status, `pill-${loan.status}`));
    top.appendChild(leftBadges);

    const dueNote = document.createElement("span");
    dueNote.className = `hint ${loan.status === "overdue" ? "text-rose" : ""}`;
    dueNote.textContent = relativeDueText(loan);
    top.appendChild(dueNote);

    const title = document.createElement("h3");
    title.className = "loan-title";
    title.textContent = loan.title;

    const friend = document.createElement("div");
    friend.className = "loan-friend";
    if (loan.role === "lender") {
      friend.textContent = loan.borrower
        ? `To ${loan.friend_name} (@${loan.borrower.username})`
        : loan.friend_tag
        ? `To ${loan.friend_name} (@${loan.friend_tag} • offline)`
        : `To ${loan.friend_name} (offline)`;
    } else {
      friend.textContent = `From ${loan.lender.display_name} (@${loan.lender.username})`;
    }

    const amtRow = document.createElement("div");
    amtRow.className = "loan-amount-row";
    const amt = document.createElement("strong");
    amt.className = "loan-amount tabular";
    amt.textContent = fmtMoney(loan.amount_cents, loan.currency);
    const rem = document.createElement("span");
    rem.className = "hint tabular";
    rem.textContent =
      loan.remaining_cents > 0
        ? `Left: ${fmtMoney(loan.remaining_cents, loan.currency)}`
        : "Fully paid";
    amtRow.append(amt, rem);

    const track = document.createElement("div");
    track.className = "progress-track";
    const fill = document.createElement("div");
    fill.className = "progress-fill";
    const pct = Math.min(100, Math.round((loan.paid_cents / loan.amount_cents) * 100));
    fill.style.width = `${pct}%`;
    track.appendChild(fill);

    const dates = document.createElement("div");
    dates.className = "loan-dates";
    const d1 = document.createElement("span");
    d1.textContent = `Taken: ${loan.lent_date}`;
    const d2 = document.createElement("span");
    d2.textContent = `Return: ${loan.due_date}`;
    dates.append(d1, d2);

    const actions = document.createElement("div");
    actions.className = "loan-actions";
    const openBtn = document.createElement("button");
    openBtn.type = "button";
    openBtn.className = "btn btn-ghost btn-sm";
    openBtn.textContent = "Details & Timeline";
    openBtn.addEventListener("click", () => openLoanDetail(loan.id));
    actions.appendChild(openBtn);

    if (loan.role === "lender" && loan.remaining_cents > 0 && loan.borrower) {
      const remindBtn = document.createElement("button");
      remindBtn.type = "button";
      remindBtn.className = "btn btn-ghost btn-sm";
      remindBtn.textContent = "Remind";
      remindBtn.addEventListener("click", () => sendQuickReminder(loan.id));
      actions.appendChild(remindBtn);
    }

    card.append(top, title, friend, amtRow, track, dates, actions);
    grid.appendChild(card);
  }
}

async function loadLoans() {
  const params = new URLSearchParams({ view: state.view });
  if (state.searchQuery) params.set("q", state.searchQuery);
  const data = await apiFetch(`/api/loans?${params.toString()}`);
  state.loans = data.loans || [];
  state.summary = data.summary || null;
  renderSummary();
  renderLoans();
}

function renderNotifications() {
  const badge = document.getElementById("notif-badge");
  if (state.unreadCount > 0) {
    badge.textContent = state.unreadCount > 99 ? "99+" : String(state.unreadCount);
    badge.classList.remove("hidden");
  } else {
    badge.classList.add("hidden");
  }

  const list = document.getElementById("notif-list");
  list.replaceChildren();
  if (!state.notifications.length) {
    const p = document.createElement("p");
    p.className = "hint";
    p.textContent = "No notifications yet. You'll see alerts here when friends tag you or due dates approach.";
    list.appendChild(p);
    return;
  }

  for (const n of state.notifications) {
    const item = document.createElement("div");
    item.className = `notif-item ${n.is_read ? "" : "unread"}`;

    const top = document.createElement("div");
    top.className = "notif-item-top";
    const t = document.createElement("span");
    t.textContent = n.title;
    const d = document.createElement("span");
    d.className = "hint";
    d.textContent = new Date(n.created_at).toLocaleDateString();
    top.append(t, d);

    const body = document.createElement("p");
    body.textContent = n.message;

    item.append(top, body);
    item.addEventListener("click", async () => {
      if (!n.is_read) {
        await apiFetch(`/api/notifications/${n.id}/read`, { method: "POST" });
        await loadNotifications();
      }
      if (n.loan_id) {
        closeDrawer();
        openLoanDetail(n.loan_id);
      }
    });
    list.appendChild(item);
  }
}

async function loadNotifications(triggerDesktopAlert = false) {
  const data = await apiFetch("/api/notifications");
  const incoming = data.notifications || [];
  const newestUnread = incoming.find((n) => !n.is_read);

  if (
    triggerDesktopAlert &&
    newestUnread &&
    state.lastSeenNotifId > 0 &&
    newestUnread.id > state.lastSeenNotifId &&
    "Notification" in window &&
    Notification.permission === "granted"
  ) {
    new Notification(newestUnread.title, { body: newestUnread.message });
  }
  if (incoming.length) {
    state.lastSeenNotifId = Math.max(state.lastSeenNotifId, incoming[0].id);
  }

  state.notifications = incoming;
  state.unreadCount = data.unread_count || 0;
  renderNotifications();
}

async function sendQuickReminder(loanId) {
  try {
    await apiFetch(`/api/loans/${loanId}/remind`, { method: "POST" });
    showToast("Reminder notification sent to your friend!", "success");
  } catch (err) {
    showToast(err.message, "error");
  }
}

function openModal(id) {
  document.getElementById(id).classList.remove("hidden");
}

function closeModal(id) {
  document.getElementById(id).classList.add("hidden");
}

function openDrawer() {
  document.getElementById("notif-drawer").classList.remove("hidden");
}

function closeDrawer() {
  document.getElementById("notif-drawer").classList.add("hidden");
}

async function openLoanDetail(loanId) {
  try {
    const data = await apiFetch(`/api/loans/${loanId}`);
    const loan = data.loan;
    state.activeLoan = loan;
    state.deleteArmedId = null;

    const badges = document.getElementById("detail-badges");
    badges.replaceChildren(
      makePill(
        loan.role === "lender" ? "Lent by You" : "Borrowed by You",
        loan.role === "lender" ? "pill-lender" : "pill-borrower"
      ),
      makePill(loan.status, `pill-${loan.status}`)
    );

    document.getElementById("detail-title").textContent = loan.title;
    document.getElementById("detail-total").textContent = fmtMoney(loan.amount_cents, loan.currency);
    document.getElementById("detail-paid").textContent = fmtMoney(loan.paid_cents, loan.currency);
    document.getElementById("detail-remaining").textContent = fmtMoney(
      loan.remaining_cents,
      loan.currency
    );

    const pct = Math.min(100, Math.round((loan.paid_cents / loan.amount_cents) * 100));
    document.getElementById("detail-progress-fill").style.width = `${pct}%`;

    const borrowerLabel = loan.borrower
      ? `${loan.friend_name} (@${loan.borrower.username})`
      : loan.friend_tag
      ? `${loan.friend_name} (@${loan.friend_tag})`
      : loan.friend_name;
    document.getElementById("detail-parties").textContent = `@${loan.lender.username} → ${borrowerLabel}`;
    document.getElementById("detail-lent-date").textContent = loan.lent_date;
    document.getElementById("detail-due-date").textContent = `${loan.due_date} (${relativeDueText(loan)})`;
    document.getElementById("detail-notes").textContent = loan.notes || "None";

    const lenderBox = document.getElementById("lender-actions-box");
    const borrowerBox = document.getElementById("borrower-actions-box");
    const repayForm = document.getElementById("repayment-form");
    const remindBtn = document.getElementById("send-remind-btn");
    const deleteBtn = document.getElementById("delete-loan-btn");
    const editForm = document.getElementById("edit-loan-form");
    editForm.classList.add("hidden");
    deleteBtn.textContent = "Delete Loan";

    if (loan.role === "lender") {
      lenderBox.classList.remove("hidden");
      borrowerBox.classList.add("hidden");
      if (loan.remaining_cents > 0) {
        repayForm.classList.remove("hidden");
        document.getElementById("repay-amount").value = (loan.remaining_cents / 100).toFixed(2);
        document.getElementById("repay-date").value = todayISO(0);
        document.getElementById("repay-note").value = "";
        remindBtn.classList.toggle("hidden", !loan.borrower);
      } else {
        repayForm.classList.add("hidden");
        remindBtn.classList.add("hidden");
      }
      document.getElementById("edit-due-date").value = loan.due_date;
      document.getElementById("edit-title").value = loan.title;
      document.getElementById("edit-notes").value = loan.notes || "";
      setFormError("repay-error", "");
    } else {
      lenderBox.classList.add("hidden");
      borrowerBox.classList.toggle("hidden", loan.remaining_cents <= 0);
      document.getElementById("claim-note").value = "";
    }

    const timeline = document.getElementById("repayment-history");
    timeline.replaceChildren();
    if (!loan.repayments || !loan.repayments.length) {
      const p = document.createElement("p");
      p.className = "hint";
      p.textContent = "No repayments recorded yet.";
      timeline.appendChild(p);
    } else {
      for (const r of loan.repayments) {
        const row = document.createElement("div");
        row.className = "timeline-item";
        const left = document.createElement("div");
        const strong = document.createElement("strong");
        strong.className = "tabular text-emerald";
        strong.textContent = `+${fmtMoney(r.amount_cents, loan.currency)}`;
        const noteSpan = document.createElement("span");
        noteSpan.className = "hint";
        noteSpan.textContent = r.note ? ` • ${r.note}` : "";
        left.append(strong, noteSpan);

        const right = document.createElement("span");
        right.className = "hint";
        right.textContent = r.paid_date;

        row.append(left, right);
        timeline.appendChild(row);
      }
    }

    openModal("detail-modal");
  } catch (err) {
    showToast(err.message, "error");
  }
}

function startPolling() {
  stopPolling();
  state.pollTimer = setInterval(() => {
    if (state.user) {
      loadNotifications(true).catch(() => {});
    }
  }, 25000);
}

function stopPolling() {
  if (state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
}

async function bootstrapSession() {
  try {
    const data = await apiFetch("/api/auth/me");
    state.user = data.user;
    renderShell();
    await Promise.all([loadLoans(), loadNotifications(false)]);
    startPolling();
  } catch {
    state.user = null;
    renderShell();
  }
}

function wireEvents() {
  // Password show/hide toggles
  document.querySelectorAll("[data-toggle-pw]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const input = document.getElementById(btn.dataset.togglePw);
      if (!input) return;
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.textContent = show ? "Hide" : "Show";
    });
  });

  // Auth tabs
  const tabLogin = document.getElementById("tab-login");
  const tabReg = document.getElementById("tab-register");
  const loginForm = document.getElementById("login-form");
  const regForm = document.getElementById("register-form");

  tabLogin.addEventListener("click", () => {
    tabLogin.classList.add("active");
    tabReg.classList.remove("active");
    loginForm.classList.remove("hidden");
    regForm.classList.add("hidden");
    setFormError("login-error", "");
  });

  tabReg.addEventListener("click", () => {
    tabReg.classList.add("active");
    tabLogin.classList.remove("active");
    regForm.classList.remove("hidden");
    loginForm.classList.add("hidden");
    setFormError("register-error", "");
  });

  // Login submit
  loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    setFormError("login-error", "");
    try {
      const data = await apiFetch("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({
          identifier: document.getElementById("login-identifier").value,
          password: document.getElementById("login-password").value,
        }),
      });
      state.user = data.user;
      loginForm.reset();
      renderShell();
      await Promise.all([loadLoans(), loadNotifications(false)]);
      startPolling();
      showToast(`Welcome back, @${state.user.username}!`, "success");
    } catch (err) {
      setFormError("login-error", err.message);
    }
  });

  // Register submit
  regForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    setFormError("register-error", "");
    try {
      const data = await apiFetch("/api/auth/register", {
        method: "POST",
        body: JSON.stringify({
          display_name: document.getElementById("reg-name").value,
          username: document.getElementById("reg-username").value,
          email: document.getElementById("reg-email").value,
          password: document.getElementById("reg-password").value,
        }),
      });
      state.user = data.user;
      regForm.reset();
      renderShell();
      await Promise.all([loadLoans(), loadNotifications(false)]);
      startPolling();
      showToast(`Account @${state.user.username} created!`, "success");
    } catch (err) {
      setFormError("register-error", err.message);
    }
  });

  // Logout
  document.getElementById("logout-btn").addEventListener("click", async () => {
    try {
      await apiFetch("/api/auth/logout", { method: "POST" });
    } finally {
      state.user = null;
      state.loans = [];
      state.notifications = [];
      state.unreadCount = 0;
      state.lastSeenNotifId = 0;
      state.searchQuery = "";
      state.view = "all";
      document.getElementById("search-input").value = "";
      document.querySelectorAll(".filter-pill").forEach((p) => {
        p.classList.toggle("active", p.dataset.view === "all");
      });
      stopPolling();
      renderShell();
    }
  });

  // Theme & search & filter pills
  document.getElementById("theme-toggle-btn").addEventListener("click", toggleTheme);

  let searchTimer = null;
  document.getElementById("search-input").addEventListener("input", (e) => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      state.searchQuery = e.target.value.trim();
      loadLoans().catch((err) => showToast(err.message, "error"));
    }, 220);
  });

  document.querySelectorAll(".filter-pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      document.querySelectorAll(".filter-pill").forEach((p) => p.classList.remove("active"));
      pill.classList.add("active");
      state.view = pill.dataset.view;
      loadLoans().catch((err) => showToast(err.message, "error"));
    });
  });

  // Notifications drawer
  document.getElementById("notif-btn").addEventListener("click", async () => {
    openDrawer();
    await loadNotifications(false).catch(() => {});
  });
  document.querySelectorAll("[data-close-drawer]").forEach((el) => {
    el.addEventListener("click", closeDrawer);
  });
  document.getElementById("mark-all-read-btn").addEventListener("click", async () => {
    await apiFetch("/api/notifications/read-all", { method: "POST" });
    await loadNotifications(false);
  });
  document.getElementById("browser-notif-btn").addEventListener("click", async () => {
    if (!("Notification" in window)) {
      showToast("Desktop notifications are not supported in this browser.", "error");
      return;
    }
    const perm = await Notification.requestPermission();
    showToast(
      perm === "granted"
        ? "Desktop alerts enabled!"
        : "Desktop alert permission was not granted.",
      perm === "granted" ? "success" : "info"
    );
  });

  // Modals close
  document.querySelectorAll("[data-close-modal]").forEach((el) => {
    el.addEventListener("click", () => closeModal(el.dataset.closeModal));
  });

  // New loan modal open
  const openCreateLoan = () => {
    document.getElementById("loan-form").reset();
    document.getElementById("loan-lent-date").value = todayISO(0);
    document.getElementById("loan-due-date").value = todayISO(14);
    document.getElementById("friend-suggestions").classList.add("hidden");
    document.getElementById("tag-status-hint").textContent =
      "Tagging a registered friend notifies their account immediately.";
    setFormError("loan-form-error", "");
    openModal("loan-modal");
  };
  document.getElementById("new-loan-btn").addEventListener("click", openCreateLoan);
  document.getElementById("empty-add-btn").addEventListener("click", openCreateLoan);

  // Friend @tag live search
  const tagInput = document.getElementById("loan-friend-tag");
  const suggBox = document.getElementById("friend-suggestions");
  let tagTimer = null;
  tagInput.addEventListener("input", () => {
    const raw = tagInput.value.trim().replace(/^@+/, "");
    document.getElementById("tag-status-hint").textContent =
      "Tagging a registered friend notifies their account immediately.";
    clearTimeout(tagTimer);
    if (raw.length < 2) {
      suggBox.classList.add("hidden");
      return;
    }
    tagTimer = setTimeout(async () => {
      try {
        const data = await apiFetch(`/api/users/search?q=${encodeURIComponent(raw)}`);
        suggBox.replaceChildren();
        if (!data.users || !data.users.length) {
          suggBox.classList.add("hidden");
          return;
        }
        for (const u of data.users) {
          const item = document.createElement("button");
          item.type = "button";
          item.className = "suggestion-item";
          const left = document.createElement("strong");
          left.textContent = `@${u.username}`;
          const right = document.createElement("span");
          right.className = "hint";
          right.textContent = u.display_name;
          item.append(left, right);
          item.addEventListener("click", () => {
            tagInput.value = u.username;
            document.getElementById("loan-friend-name").value = u.display_name;
            document.getElementById("tag-status-hint").textContent = `Registered friend @${u.username} will be notified.`;
            suggBox.classList.add("hidden");
          });
          suggBox.appendChild(item);
        }
        suggBox.classList.remove("hidden");
      } catch {
        suggBox.classList.add("hidden");
      }
    }, 200);
  });

  // Create loan submit
  document.getElementById("loan-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    setFormError("loan-form-error", "");
    try {
      const data = await apiFetch("/api/loans", {
        method: "POST",
        body: JSON.stringify({
          friend_tag: document.getElementById("loan-friend-tag").value,
          friend_name: document.getElementById("loan-friend-name").value,
          currency: document.getElementById("loan-currency").value,
          amount: document.getElementById("loan-amount").value,
          lent_date: document.getElementById("loan-lent-date").value,
          due_date: document.getElementById("loan-due-date").value,
          title: document.getElementById("loan-title").value,
          notes: document.getElementById("loan-notes").value,
        }),
      });
      closeModal("loan-modal");
      await loadLoans();
      showToast(
        data.borrower_notified
          ? "Loan saved and friend notified!"
          : "Loan saved to your ledger.",
        "success"
      );
    } catch (err) {
      setFormError("loan-form-error", err.message);
    }
  });

  // Repayment quick fill & submit
  document.getElementById("repay-full-btn").addEventListener("click", () => {
    if (state.activeLoan) {
      document.getElementById("repay-amount").value = (
        state.activeLoan.remaining_cents / 100
      ).toFixed(2);
    }
  });

  document.getElementById("repayment-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.activeLoan) return;
    setFormError("repay-error", "");
    try {
      await apiFetch(`/api/loans/${state.activeLoan.id}/repayments`, {
        method: "POST",
        body: JSON.stringify({
          amount: document.getElementById("repay-amount").value,
          paid_date: document.getElementById("repay-date").value,
          note: document.getElementById("repay-note").value,
        }),
      });
      await Promise.all([openLoanDetail(state.activeLoan.id), loadLoans()]);
      showToast("Repayment recorded!", "success");
    } catch (err) {
      setFormError("repay-error", err.message);
    }
  });

  // Detail modal reminder, edit, delete, claim-paid
  document.getElementById("send-remind-btn").addEventListener("click", () => {
    if (state.activeLoan) sendQuickReminder(state.activeLoan.id);
  });

  document.getElementById("toggle-edit-loan-btn").addEventListener("click", () => {
    document.getElementById("edit-loan-form").classList.toggle("hidden");
  });

  document.getElementById("edit-loan-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.activeLoan) return;
    try {
      await apiFetch(`/api/loans/${state.activeLoan.id}`, {
        method: "PATCH",
        body: JSON.stringify({
          due_date: document.getElementById("edit-due-date").value,
          title: document.getElementById("edit-title").value,
          notes: document.getElementById("edit-notes").value,
        }),
      });
      await Promise.all([openLoanDetail(state.activeLoan.id), loadLoans()]);
      showToast("Loan updated.", "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  document.getElementById("delete-loan-btn").addEventListener("click", async () => {
    if (!state.activeLoan) return;
    const btn = document.getElementById("delete-loan-btn");
    if (state.deleteArmedId !== state.activeLoan.id) {
      state.deleteArmedId = state.activeLoan.id;
      btn.textContent = "Click again to confirm delete";
      return;
    }
    try {
      await apiFetch(`/api/loans/${state.activeLoan.id}`, { method: "DELETE" });
      closeModal("detail-modal");
      await loadLoans();
      showToast("Loan deleted.", "info");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  document.getElementById("claim-paid-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.activeLoan) return;
    try {
      await apiFetch(`/api/loans/${state.activeLoan.id}/claim-paid`, {
        method: "POST",
        body: JSON.stringify({ note: document.getElementById("claim-note").value }),
      });
      document.getElementById("claim-note").value = "";
      showToast("Lender notified to confirm your payment!", "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  // Account security modal
  document.getElementById("account-btn").addEventListener("click", () => {
    setFormError("pw-change-error", "");
    document.getElementById("change-pw-form").reset();
    openModal("account-modal");
  });

  document.getElementById("change-pw-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    setFormError("pw-change-error", "");
    try {
      await apiFetch("/api/auth/change-password", {
        method: "POST",
        body: JSON.stringify({
          current_password: document.getElementById("cur-pw").value,
          new_password: document.getElementById("new-pw").value,
        }),
      });
      closeModal("account-modal");
      showToast("Password updated! Other sessions invalidated.", "success");
    } catch (err) {
      setFormError("pw-change-error", err.message);
    }
  });
}

initTheme();
wireEvents();
bootstrapSession();
