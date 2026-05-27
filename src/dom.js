export function getDashboardElements() {
  return {
    dashboardShell: document.getElementById('dashboard-shell'),
    emptyState: document.getElementById('empty-state'),
    imageTableBody: document.getElementById('image-table-body'),
    imageSearch: document.getElementById('image-search'),
    logoutButton: document.getElementById('logout-button'),
    summary: {
      total: document.getElementById('summary-total'),
      accounts: document.getElementById('summary-accounts'),
      latest: document.getElementById('summary-latest'),
      topAccount: document.getElementById('summary-top-account')
    }
  };
}

export function hasRequiredDashboardMarkup(elements) {
  return Boolean(elements.dashboardShell && elements.emptyState && elements.imageTableBody);
}

export function hideDashboardContent(elements) {
  elements.dashboardShell.style.display = 'none';
  elements.emptyState.style.display = 'none';
}

export function showDashboard(elements) {
  elements.emptyState.style.display = 'none';
  elements.dashboardShell.style.display = 'block';
}

export function showEmptyState(elements) {
  elements.dashboardShell.style.display = 'none';
  elements.emptyState.style.display = 'block';
}
