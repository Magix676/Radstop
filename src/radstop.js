import { boot, refreshAfterPageRestore } from './portal.js';

window.addEventListener('pageshow', refreshAfterPageRestore);

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', boot);
} else {
  boot();
}
