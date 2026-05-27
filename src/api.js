export async function logout() {
  try {
    await fetch('/api/logout', {
      method: 'POST',
      credentials: 'same-origin'
    });
  } finally {
    window.location.assign('/logged-out');
  }
}

export async function fetchRecentImages(search = '') {
  const response = await fetch(`/api/recent-images?search=${encodeURIComponent(search)}`, {
    cache: 'no-store',
    credentials: 'same-origin'
  });

  if (response.status === 401) {
    return { unauthorized: true, items: [] };
  }

  if (!response.ok) {
    return {
      unavailable: response.status === 503,
      error: new Error(`Unable to load media data: ${response.status}`),
      items: []
    };
  }

  const payload = await response.json();
  return {
    items: Array.isArray(payload.items) ? payload.items : []
  };
}
