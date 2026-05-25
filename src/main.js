let dashboardShell = null;
let emptyState = null;
let imageTableBody = null;
let imageSearch = null;

const summary = {
  total: null,
  accounts: null,
  latest: null,
  topAccount: null
};

function resolveDomElements() {
  dashboardShell = document.getElementById('dashboard-shell');
  emptyState = document.getElementById('empty-state');
  imageTableBody = document.getElementById('image-table-body');
  imageSearch = document.getElementById('image-search');
  summary.total = document.getElementById('summary-total');
  summary.accounts = document.getElementById('summary-accounts');
  summary.latest = document.getElementById('summary-latest');
  summary.topAccount = document.getElementById('summary-top-account');
}

function hideDashboardContent() {
  dashboardShell.style.display = 'none';
  emptyState.style.display = 'none';
}

async function logout() {
  try {
    await fetch('/api/logout', {
      method: 'POST',
      credentials: 'same-origin'
    });
  } finally {
    window.location.assign('/logged-out');
  }
}

function bindLogoutButton() {
  const logoutButton = document.getElementById('logout-button');
  if (!logoutButton) {
    return;
  }

  logoutButton.addEventListener('click', () => {
    void logout();
  });
}

function formatDate(value) {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString();
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderDetails(item) {
  const metadata = [];
  const keys = Object.keys(item).filter((key) => !['id', 'image_name', 'account_username', 'account_profile_url', 'image_url', 'captured_at', 'source', 'metadata'].includes(key));

  for (const key of keys) {
    const value = item[key];
    if (value === null || value === undefined || value === '') continue;
    if (typeof value === 'object') {
      metadata.push(`<div><strong>${key}:</strong> ${JSON.stringify(value)}</div>`);
      continue;
    }
    metadata.push(`<div><strong>${key}:</strong> ${String(value)}</div>`);
  }

  if (item.metadata && typeof item.metadata === 'object') {
    metadata.push(`<div><strong>metadata:</strong> ${JSON.stringify(item.metadata)}</div>`);
  }

  return metadata.length ? metadata.join('') : '<span class="muted">No extra metadata</span>';
}

function renderRow(item) {
  const account = item.account_username || 'Unknown account';
  const imageName = item.image_name || item.filename || item.file_name || 'Unnamed image';
  const imageUrl = item.image_url || item.url || item.path || '';
  const safeUrl = imageUrl ? `<a href="${escapeHtml(imageUrl)}" target="_blank" rel="noreferrer">Open</a>` : '<span class="muted">No URL</span>';
  const accountCell = item.account_profile_url
    ? `<a href="${escapeHtml(item.account_profile_url)}" target="_blank" rel="noreferrer">${escapeHtml(account)}</a>`
    : escapeHtml(account);

  return `
    <tr>
      <td>
        <div><strong>${escapeHtml(imageName)}</strong></div>
        <div>${safeUrl}</div>
      </td>
      <td>${accountCell}</td>
      <td>${escapeHtml(formatDate(item.captured_at))}</td>
      <td>
        <div><strong>Source:</strong> ${escapeHtml(item.source || 'unknown')}</div>
        <div><strong>Type:</strong> ${escapeHtml(item.mime_type || 'unknown')}</div>
        <div><strong>Dimensions:</strong> ${escapeHtml(item.width || '?')} × ${escapeHtml(item.height || '?')}</div>
        <div><strong>NSFW score:</strong> ${escapeHtml(item.nsfw_score ?? 'n/a')}</div>
        <div><strong>Extra:</strong> ${renderDetails(item)}</div>
      </td>
    </tr>
  `;
}

async function loadDashboard(search = '') {
  const response = await fetch(`/api/recent-images?search=${encodeURIComponent(search)}`, {
    cache: 'no-store',
    credentials: 'same-origin'
  });

  if (response.status === 401) {
    hideDashboardContent();
    return;
  }

  if (!response.ok) {
    if (response.status === 503) {
      dashboardShell.style.display = 'none';
      emptyState.style.display = 'block';
      return;
    }

    throw new Error(`Unable to load media data: ${response.status}`);
  }

  const payload = await response.json();
  const items = Array.isArray(payload.items) ? payload.items : [];

  if (!items.length) {
    dashboardShell.style.display = 'none';
    emptyState.style.display = 'block';
    return;
  }

  emptyState.style.display = 'none';
  dashboardShell.style.display = 'block';
  imageTableBody.innerHTML = items.map(renderRow).join('');

  const uniqueAccounts = new Set(items.map((item) => item.account_username).filter(Boolean));
  const topAccount = items.reduce((best, item) => {
    const name = item.account_username || 'Unknown account';
    if (!best[name]) best[name] = 0;
    best[name] += 1;
    return best;
  }, {});

  const topAccountName = Object.entries(topAccount).sort((a, b) => b[1] - a[1])[0]?.[0] || '—';

  summary.total.textContent = items.length;
  summary.accounts.textContent = uniqueAccounts.size;
  summary.latest.textContent = formatDate(items[0]?.captured_at);
  summary.topAccount.textContent = topAccountName;
}

function boot() {
  resolveDomElements();

  if (!dashboardShell || !emptyState || !imageTableBody) {
    console.error('Radstop dashboard markup is missing required elements.');
    return;
  }

  if (imageSearch) {
    let debounceHandle = null;
    imageSearch.addEventListener('input', () => {
      clearTimeout(debounceHandle);
      debounceHandle = setTimeout(() => {
        loadDashboard(imageSearch.value).catch((error) => {
          console.error(error);
        });
      }, 250);
    });
  }

  bindLogoutButton();
  hideDashboardContent();
  loadDashboard().catch((error) => {
    console.error(error);
  });
}

window.addEventListener('pageshow', (event) => {
  if (!event.persisted) {
    return;
  }

  hideDashboardContent();
  loadDashboard(imageSearch?.value || '').catch((error) => {
    console.error(error);
  });
});

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', boot);
} else {
  boot();
}
