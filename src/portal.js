import { fetchRecentImages, logout } from './api.js';
import {
  getDashboardElements,
  hasRequiredDashboardMarkup,
  hideDashboardContent,
  showDashboard,
  showEmptyState
} from './dom.js';
import { renderRow, updateSummary } from './render.js';

let elements = null;

async function loadDashboard(search = '') {
  const result = await fetchRecentImages(search);

  if (result.unauthorized) {
    hideDashboardContent(elements);
    return;
  }

  if (result.unavailable) {
    showEmptyState(elements);
    return;
  }

  if (result.error) {
    throw result.error;
  }

  if (!result.items.length) {
    showEmptyState(elements);
    return;
  }

  showDashboard(elements);
  elements.imageTableBody.innerHTML = result.items.map(renderRow).join('');
  updateSummary(elements.summary, result.items);
}

function bindSearchInput() {
  if (!elements.imageSearch) {
    return;
  }

  let debounceHandle = null;
  elements.imageSearch.addEventListener('input', () => {
    clearTimeout(debounceHandle);
    debounceHandle = setTimeout(() => {
      loadDashboard(elements.imageSearch.value).catch((error) => {
        console.error(error);
      });
    }, 250);
  });
}

function bindLogoutButton() {
  if (!elements.logoutButton) {
    return;
  }

  elements.logoutButton.addEventListener('click', () => {
    void logout();
  });
}

export function boot() {
  elements = getDashboardElements();

  if (!hasRequiredDashboardMarkup(elements)) {
    console.error('Radstop dashboard markup is missing required elements.');
    return;
  }

  bindSearchInput();
  bindLogoutButton();
  hideDashboardContent(elements);
  loadDashboard().catch((error) => {
    console.error(error);
  });
}

export function refreshAfterPageRestore(event) {
  if (!event.persisted || !elements) {
    return;
  }

  hideDashboardContent(elements);
  loadDashboard(elements.imageSearch?.value || '').catch((error) => {
    console.error(error);
  });
}
