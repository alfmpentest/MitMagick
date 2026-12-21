"""The generic JS-nav container pass (`scan._collect_generic_routes`) must
screen every candidate through the SAME state-changing label gate the existing
click paths use, never a weaker copy. That gate is `scan._blob_is_mutating`,
which `_interact` now also calls — a pure string test over the MUTATING verb
set (MUTATING ⊇ DESTRUCTIVE), so it is checkable without a live browser.

A live browser isn't available here, so the click/navigation itself can't be
exercised. These tests pin the safety-relevant structure instead:
  1. the shared gate rejects destructive/mutating labels and accepts benign
     navigation labels (icon-only destructive classes included);
  2. `_interact` routes its MUTATING check through that shared gate (no private
     weaker re-implementation left behind);
  3. the generic pass is wired in: it exists, is called from
     `_collect_clickable_routes`, requires cursor:pointer, excludes forms and
     link/submit controls, and reuses the gate + host-scope + back() return.
"""
import inspect
import unittest

from _bootstrap import mitmagick as R

scan = R.scan


class SharedMutatingGate(unittest.TestCase):
    def test_rejects_destructive_and_mutating_labels(self):
        # DESTRUCTIVE verbs (a strict subset of MUTATING) must be rejected.
        for bad in ('delete', 'delete user', 'remove item', 'logout',
                    'sign out', 'reset password', 'excluir', 'apagar',
                    # icon-only control: no text, just a trash-icon class blob
                    'el-icon-delete', 'fa fa-trash icon-remove'):
            self.assertTrue(scan._blob_is_mutating(bad),
                            f'gate should block destructive label: {bad!r}')
        # Broader MUTATING verbs (create/save/edit/…) must also be rejected,
        # because clicking them can change server state.
        for bad in ('create project', 'save changes', 'edit', 'submit form',
                    'upload file', 'confirm', 'invite user', 'crear', 'salvar'):
            self.assertTrue(scan._blob_is_mutating(bad),
                            f'gate should block mutating label: {bad!r}')

    def test_accepts_benign_navigation_labels(self):
        # Read-style / navigation labels (list rows, cards, tiles) pass.
        for ok in ('order 1234 details', 'john doe', 'invoice #88',
                   'view', 'open', 'row card list-item', 'product xyz',
                   '2026-01-01  $42.00'):
            self.assertFalse(scan._blob_is_mutating(ok),
                             f'gate should allow benign label: {ok!r}')


class InteractUsesSharedGate(unittest.TestCase):
    def test_interact_routes_through_shared_gate(self):
        src = inspect.getsource(scan._interact)
        self.assertIn('self._blob_is_mutating(blob)', src,
                      '_interact must screen via the shared _blob_is_mutating gate')
        # No leftover private weaker copy of the check inside _interact.
        self.assertNotIn('any(m in blob for m in MUTATING)', src,
                         '_interact should not re-implement the MUTATING test')


class GenericPassWiring(unittest.TestCase):
    def test_generic_pass_is_called_and_budget_bounded(self):
        parent = inspect.getsource(scan._collect_clickable_routes)
        self.assertIn('_collect_generic_routes', parent,
                      'nav pass must invoke the generic-container pass')
        # Counts against the SAME per-page budget (max_clicks), not a new one.
        self.assertIn('self.max_clicks - len(labels)', parent,
                      'generic pass must share the max_clicks budget')

    def test_generic_pass_gate_scope_and_return(self):
        src = inspect.getsource(scan._collect_generic_routes)
        # Reuses the shared label gate (not a weaker copy).
        self.assertIn('self._blob_is_mutating(blob)', src)
        # Host-scope check reused (same host-normalized comparison as nav pass).
        self.assertIn('_host_only', src)
        # Budget is decremented per click and bounds the loop.
        self.assertIn('budget -= 1', src)
        # Returns to the list page after navigating (no stranded browser).
        self.assertIn('self.driver.back()', src)
        # Reuses existing visibility/enabled checks.
        self.assertIn('is_displayed()', src)
        self.assertIn('is_enabled()', src)

    def test_candidate_js_is_conservative(self):
        js = scan._GENERIC_CANDIDATE_JS
        # Only elements the app styled as clickable.
        self.assertIn("cursor !== 'pointer'", js)
        # Never inside a form; never a link/submit control itself.
        self.assertIn("closest('form')", js)
        self.assertIn('a[href]', js)
        # Restricted to a main content area, not the whole document chrome.
        self.assertIn('[role="main"]', js)


if __name__ == '__main__':
    unittest.main()
