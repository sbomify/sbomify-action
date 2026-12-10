"""Review screen — show the staged plan + diff before apply."""

from __future__ import annotations

import difflib
from pathlib import Path

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, RichLog, Static
from textual.worker import Worker, WorkerState

from sbomify_action.cli.wizard import ci_emitter
from sbomify_action.cli.wizard.existing import workflow_path
from sbomify_action.cli.wizard.screens._base import WizardScreen, ellipsize

# Longest value the plan summary renders before truncating. The summary is a
# fixed 20-cell label column plus the value; at the 60-column minimum that
# leaves ~34 cells, and wrapping (rather than truncating) re-flows the
# continuation to column 0 and breaks the alignment of every row below.
_SUMMARY_VALUE_WIDTH = 34


class ReviewScreen(WizardScreen):
    """Phase 6 — show what apply will do, then confirm."""

    step_index = 8
    step_title = "Review"
    step_subtitle = "Apply nothing yet. Confirm the plan below to commit."

    BINDINGS = [
        Binding("enter", "apply", "Apply ▸", show=True, priority=True),
        Binding("escape", "app.pop_screen", "Back", show=True, priority=True),
    ]

    def compose_body(self) -> ComposeResult:
        summary = Vertical(classes="wizard-panel")
        summary.border_title = "◆  Plan summary"
        summary.border_subtitle = "what apply will do"
        with summary:
            yield Static(self._summary(), classes="wizard-muted")

        components = Vertical(classes="wizard-panel")
        components.border_title = "◆  Components"
        components.border_subtitle = f"{len(self.wizard.state.plan.create_components)} planned"
        with components:
            yield DataTable(id="components-table", cursor_type="none", zebra_stripes=True)

        diff_panel = Vertical(classes="wizard-panel", id="diff-panel")
        target = workflow_path(self.wizard.state.facts.repo_root)
        verb = "overwrite" if self.wizard.state.workflow_exists else "create"
        diff_panel.border_title = f"◆  Diff — {verb} {self._display_path(target)}"
        diff_panel.border_subtitle = "preview of what apply will write"
        with diff_panel:
            # auto_scroll=False: this is a document preview, not a live log.
            # RichLog's default auto-scroll parked it at the *end* of the
            # generated workflow, so the "preview of what apply will write"
            # opened on the tail of a comment block instead of line 1.
            yield RichLog(id="workflow-diff", wrap=False, markup=True, highlight=False, auto_scroll=False)

    def compose_actions(self) -> ComposeResult:
        with Horizontal(classes="button-row"):
            yield Button("◂ Back", id="back")
            yield Button("Apply  ▸", id="apply", variant="primary")

    def _display_path(self, target: Path) -> str:
        """Repo-relative path for the diff panel title.

        The absolute path ate the entire title bar at 80 columns (and leaks
        the developer's directory layout into a screenshot); the file is
        always inside the repo the user is standing in, so the relative form
        is both shorter and the one they'd type.
        """
        try:
            return str(target.relative_to(self.wizard.state.facts.repo_root))
        except ValueError:
            return str(target)

    def on_mount(self) -> None:
        table = self.query_one("#components-table", DataTable)
        # Action first. It was last, and DataTable scrolls horizontally
        # rather than wrapping, so a long component name pushed
        # reuse-vs-create off the right edge — silently hiding the single
        # most important fact on the confirmation screen.
        table.add_columns("Action", "Lockfile", "Ecosystem", "Component")
        for c in self.wizard.state.plan.create_components:
            action = "[#CBCCCE]reuse[/]" if c.existing_id is not None else "[#86EFAC]create[/]"
            table.add_row(action, str(c.lockfile.rel_path), c.lockfile.ecosystem, c.name)
        # Paint immediately with the network-free tag-pinned ref so the
        # screen never stalls on a GitHub request, then resolve the
        # SHA-pinned ref on a worker thread and repaint when it lands.
        # resolve_action_ref() makes a synchronous request (up to
        # _PIN_TIMEOUT seconds) and used to run here on the UI thread,
        # freezing the wizard while it waited.
        self._render_diff()
        self.query_one("#apply", Button).focus()
        self.run_worker(self._resolve_ref_worker, name="resolve-ref", thread=True, exclusive=True)

    def _resolve_ref_worker(self) -> str:
        """Resolve the SHA-pinned action ref off the UI thread.

        ``resolve_action_ref()`` makes a synchronous GitHub request (up to
        ``_PIN_TIMEOUT`` seconds, longer if DNS/connect stalls). Running it
        on a worker keeps ``on_mount``'s first paint instant. Resolution is
        single-flight and cached, so even if the user reaches apply while this
        worker is still in flight, apply blocks on the same lookup rather than
        firing a second request — both pin the identical ref.
        """
        return ci_emitter.resolve_action_ref()

    def on_worker_state_changed(self, event: Worker.StateChanged) -> None:
        """Repaint the diff with the resolved ref once the worker lands.

        On worker failure (``resolve_action_ref`` is best-effort and
        shouldn't raise, but defend anyway) we keep the network-free
        tag-pinned preview already on screen.
        """
        if event.worker.name != "resolve-ref":
            return
        if event.state == WorkerState.SUCCESS and event.worker.result:
            self._render_diff(event.worker.result)

    def action_apply(self) -> None:
        self.route_enter(self._advance)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "apply":
            self._advance()
        elif event.button.id == "back":
            self.app.pop_screen()

    def _advance(self) -> None:
        from sbomify_action.cli.wizard.screens.apply import ApplyScreen

        self.wizard.push_screen(ApplyScreen())

    def _summary(self) -> str:
        from rich.markup import escape as _esc

        def _clip(value: str) -> str:
            return ellipsize(value, _SUMMARY_VALUE_WIDTH)

        plan = self.wizard.state.plan
        workspace = self.wizard.state.workspace
        product_label = "(no product)"
        if plan.create_product:
            product_label = f"new: {_esc(_clip(plan.create_product))}"
        elif plan.use_product_id and workspace:
            match = next(
                (p for p in workspace.products if str(p.get("id")) == plan.use_product_id),
                None,
            )
            if match:
                # User-typed / API-supplied names can contain '[' which
                # Rich would parse as a markup tag — escape so the
                # summary renders verbatim instead of crashing or
                # silently emitting garbled output on the Review
                # screen.
                product_label = f"existing: {_esc(_clip(str(match.get('name'))))} ({_esc(plan.use_product_id)})"
            else:
                product_label = f"existing: {_esc(plan.use_product_id)}"
        formats_label = " + ".join(plan.sbom_formats) or "cyclonedx"
        attest_label = "on" if plan.attestation else "off"
        enrich_label = "on" if plan.enrich else "off"
        augmentation_label: str = plan.augmentation
        if plan.augmentation == "profile" and plan.contact_profile_id and workspace:
            # Surface which profile actually gets bound — "profile" alone
            # leaves the user wondering which one was picked.
            match = next(
                (p for p in workspace.contact_profiles if str(p.get("id")) == plan.contact_profile_id),
                None,
            )
            if match:
                augmentation_label = (
                    f"profile · [b]{_esc(_clip(str(match.get('name'))))}[/]  ({_esc(plan.contact_profile_id)})"
                )
            else:
                augmentation_label = f"profile · {_esc(plan.contact_profile_id)}"
        elif plan.augmentation == "json_config" and plan.sbomify_json_data:
            data = plan.sbomify_json_data
            supplier = data.get("supplier") if isinstance(data.get("supplier"), dict) else None
            sup_name = supplier.get("name") if isinstance(supplier, dict) and supplier.get("name") else "(unnamed)"
            augmentation_label = f"sbomify.json · supplier [b]{_esc(_clip(str(sup_name)))}[/]"
        credentials_label: str = plan.credential_mode
        trusted_publisher = ""
        if plan.credential_mode == "oidc":
            # Apply registers this repository as a trusted publisher on every
            # component, reused ones included, and the slug comes from
            # remote.origin.url. Show it here, where Apply confirms it: a
            # clone of someone else's repository would otherwise hand them
            # upload rights without the user ever seeing the name. It is
            # shown whole, below the rows, never ellipsized: a clipped
            # "organization-security/repo-…" cannot tell repo-a from repo-b,
            # and the last line can wrap without misaligning anything.
            slug = self.wizard.state.facts.owner_repo_slug
            if slug:
                credentials_label = "oidc · trusts the repository below"
                trusted_publisher = f"\n\n[#CBCCCE]Trusted publisher [/]  [b]{_esc(slug)}[/]"
            else:
                credentials_label = "oidc · no GitHub repo detected"
        return (
            f"[#CBCCCE]Product           [/]  {product_label}\n"
            f"[#CBCCCE]Release strategy  [/]  {plan.release_strategy}\n"
            f"[#CBCCCE]Credentials       [/]  {credentials_label}\n"
            f"[#CBCCCE]Augmentation      [/]  {augmentation_label}\n"
            f"[#CBCCCE]Enrichment        [/]  {enrich_label}\n"
            f"[#CBCCCE]SBOM formats      [/]  {formats_label}\n"
            f"[#CBCCCE]Build provenance  [/]  {attest_label}"
            f"{trusted_publisher}"
        )

    def _render_diff(self, action_ref: str | None = None) -> None:
        """Compute and paint the unified diff between the existing file
        (if any) and what apply will write.

        Component IDs that we already know about — existing components
        the user picked on the Components screen — are baked into the
        preview. Components scheduled to be *created* during apply
        appear as ``REPLACE_WITH_COMPONENT_ID`` placeholders since we
        don't have their real ids yet; a note above the diff calls
        that out so the user isn't surprised.

        ``action_ref`` is the resolved ``uses:`` pin to show. The first
        paint (from ``on_mount``) omits it, so ``emit_workflow`` uses its
        network-free tag-pinned fallback; the background worker then calls
        back with the GitHub-resolved (cached) SHA-pinned ref — the same
        one apply will write — and we repaint to match.
        """
        target = workflow_path(self.wizard.state.facts.repo_root)
        plan = self.wizard.state.plan
        component_ids = {
            str(c.lockfile.rel_path): c.existing_id for c in plan.create_components if c.existing_id is not None
        }
        new_content = ci_emitter.emit_workflow(
            plan,
            facts=self.wizard.state.facts,
            api_base_url=self.wizard.opts.api_base_url,
            component_ids=component_ids,
            action_ref=action_ref,
        )
        old_content = self._read_existing(target)

        log = self.query_one("#workflow-diff", RichLog)
        # Repaints (worker callback) start from a blank log so the earlier
        # tag-pinned render doesn't stack underneath the SHA-pinned one.
        log.clear()
        any_new_placeholders = "REPLACE_WITH_COMPONENT_ID" in new_content
        if any_new_placeholders:
            log.write(
                "[#5E5E5E]Note: REPLACE_WITH_COMPONENT_ID rows are placeholders "
                "for components apply will create. They'll be substituted with "
                "real ids in the file actually written to disk.[/]"
            )
            log.write("")

        diff_lines = list(
            difflib.unified_diff(
                old_content.splitlines(keepends=False),
                new_content.splitlines(keepends=False),
                fromfile=f"a/{target.name}" if old_content else "/dev/null",
                tofile=f"b/{target.name}",
                lineterm="",
            )
        )

        if not diff_lines:
            log.write("[#86EFAC]✓  No changes — the workflow file on disk already matches.[/]")
            return

        for line in diff_lines:
            log.write(self._stylise(line))

    @staticmethod
    def _read_existing(path: Path) -> str:
        if not path.exists():
            return ""
        try:
            return path.read_text(encoding="utf-8")
        except OSError:
            return ""

    @staticmethod
    def _stylise(line: str) -> str:
        """Color a single unified-diff line, escaping Rich markup."""
        # Escape stray '[' that might be Rich markup in the file content.
        escaped = line.replace("[", r"\[")
        if line.startswith("+++") or line.startswith("---"):
            return f"[b #8A7DFF]{escaped}[/]"
        if line.startswith("@@"):
            return f"[b #F4B57F]{escaped}[/]"
        if line.startswith("+"):
            return f"[#86EFAC]{escaped}[/]"
        if line.startswith("-"):
            return f"[#F87171]{escaped}[/]"
        return f"[#5E5E5E]{escaped}[/]"
