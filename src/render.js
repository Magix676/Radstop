import { escapeHtml, formatDate } from './format.js';

const detailKeysToHide = new Set([
  'id',
  'image_name',
  'account_username',
  'account_profile_url',
  'image_url',
  'captured_at',
  'source',
  'metadata'
]);

function renderDetails(item) {
  const metadata = [];
  const keys = Object.keys(item).filter((key) => !detailKeysToHide.has(key));

  for (const key of keys) {
    const value = item[key];
    if (value === null || value === undefined || value === '') continue;

    const displayValue = typeof value === 'object' ? JSON.stringify(value) : String(value);
    metadata.push(`<div><strong>${escapeHtml(key)}:</strong> ${escapeHtml(displayValue)}</div>`);
  }

  if (item.metadata && typeof item.metadata === 'object') {
    metadata.push(`<div><strong>metadata:</strong> ${escapeHtml(JSON.stringify(item.metadata))}</div>`);
  }

  return metadata.length ? metadata.join('') : '<span class="muted">No extra metadata</span>';
}

export function renderRow(item) {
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
        <div><strong>Dimensions:</strong> ${escapeHtml(item.width || '?')} x ${escapeHtml(item.height || '?')}</div>
        <div><strong>NSFW score:</strong> ${escapeHtml(item.nsfw_score ?? 'n/a')}</div>
        <div><strong>Extra:</strong> ${renderDetails(item)}</div>
      </td>
    </tr>
  `;
}

export function updateSummary(summary, items) {
  const uniqueAccounts = new Set(items.map((item) => item.account_username).filter(Boolean));
  const accountCounts = items.reduce((counts, item) => {
    const name = item.account_username || 'Unknown account';
    counts[name] = (counts[name] || 0) + 1;
    return counts;
  }, {});

  const topAccountName = Object.entries(accountCounts).sort((a, b) => b[1] - a[1])[0]?.[0] || '-';

  summary.total.textContent = items.length;
  summary.accounts.textContent = uniqueAccounts.size;
  summary.latest.textContent = formatDate(items[0]?.captured_at);
  summary.topAccount.textContent = topAccountName;
}
