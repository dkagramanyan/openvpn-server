'use strict';
/* Start-up: runs after every other script has been loaded. */

/* ----------------------------------------------------------------- boot */
window.addEventListener('hashchange', () => {
  const prev = state.route;
  state.route = parseRoute();
  if (!state.user) return;
  // Another tab of the same page (a client's #/clients/<name>/<tab>): the page switches it itself.
  if (state.view && state.view.onRoute && prev.name === state.route.name && prev.param === state.route.param) state.view.onRoute(state.route);
  else renderView();
});
applyTheme();
(async () => {
  state.route = parseRoute();
  try { state.user = await api('/api/me', { allow401: true }); } catch (_) { state.user = null; }
  render();
})();
