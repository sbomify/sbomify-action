"""Test Sentry error filtering for user vs system errors."""

import logging
import os
import unittest
from unittest.mock import patch

import sentry_sdk

from sbomify_action._generation.utils import log_command_error
from sbomify_action.cli.main import SBOMIFY_VERSION, initialize_sentry
from sbomify_action.exceptions import (
    ConfigurationError,
    ProjectResolutionError,
    SBOMGenerationError,
    SBOMValidationError,
)
from tests.conftest import NoNetworkTransport

# Use a bogus DSN to prevent any real Sentry events from being sent during tests
MOCK_SENTRY_DSN = "https://00000000000000000000000000000000@example.com/0000000"


def clear_sentry_state():
    """Helper to completely clear Sentry state between tests."""
    # Close the current client
    sentry_sdk.get_client().close()
    # Initialize with minimal config to reset state
    sentry_sdk.init()
    # Clear all scopes
    try:
        # Try to clear global scope (SDK v2.0+)
        sentry_sdk.get_global_scope().clear()
    except (AttributeError, TypeError):
        pass
    try:
        # Try to clear current scope
        sentry_sdk.Scope.get_current_scope().clear()
    except (AttributeError, TypeError):
        pass
    try:
        # Try to clear isolation scope
        sentry_sdk.get_isolation_scope().clear()
    except (AttributeError, TypeError):
        pass


class TestSentryFiltering(unittest.TestCase):
    def setUp(self):
        """Set up each test with a bogus Sentry DSN to prevent real events from being sent."""
        # Patch the environment to use a fake DSN and enable telemetry
        # (overriding the global TELEMETRY=false from conftest.py)
        self.env_patcher = patch.dict(
            os.environ,
            {
                "SENTRY_DSN": MOCK_SENTRY_DSN,
                "TELEMETRY": "true",  # Override global disable for Sentry tests
            },
        )
        self.env_patcher.start()

    def tearDown(self):
        """Clean up after each test."""
        self.env_patcher.stop()

    def test_sentry_filters_validation_errors(self):
        """
        Test that SBOMValidationError is filtered from Sentry.
        This represents user input errors that shouldn't be tracked.
        """
        initialize_sentry()

        # Get the before_send function that was registered (Sentry 2.x API)
        client = sentry_sdk.get_client()

        if client and client.options.get("before_send"):
            before_send = client.options["before_send"]

            # Create a mock event and hint with SBOMValidationError
            event = {"exception": {"values": [{"type": "SBOMValidationError"}]}}
            hint = {
                "exc_info": (
                    SBOMValidationError,
                    SBOMValidationError("Test validation error"),
                    None,
                )
            }

            # Should return None (filtered out)
            result = before_send(event, hint)
            self.assertIsNone(result, "SBOMValidationError should be filtered from Sentry")

    def test_sentry_filters_configuration_errors(self):
        """
        Test that ConfigurationError is filtered from Sentry.
        This represents user configuration errors.
        """
        initialize_sentry()

        client = sentry_sdk.get_client()

        if client and client.options.get("before_send"):
            before_send = client.options["before_send"]

            event = {"exception": {"values": [{"type": "ConfigurationError"}]}}
            hint = {
                "exc_info": (
                    ConfigurationError,
                    ConfigurationError("Test config error"),
                    None,
                )
            }

            result = before_send(event, hint)
            self.assertIsNone(result, "ConfigurationError should be filtered from Sentry")

    def test_sentry_filters_project_resolution_errors(self):
        """A project its package manager cannot read is the user's to fix."""
        initialize_sentry()

        before_send = sentry_sdk.get_client().options["before_send"]
        error = ProjectResolutionError("cargo-cyclonedx could not resolve this project")
        event = {"exception": {"values": [{"type": "ProjectResolutionError"}]}}

        self.assertIsNone(before_send(event, {"exc_info": (ProjectResolutionError, error, None)}))

    def test_sentry_filters_configuration_error_log_messages(self):
        """
        Test that log messages starting with 'Configuration error:' are filtered.
        These come through the logging integration, not as exceptions.
        """
        initialize_sentry()

        client = sentry_sdk.get_client()

        if client and client.options.get("before_send"):
            before_send = client.options["before_send"]

            # Test with 'message' field (common format)
            event_message = {"message": "Configuration error: sbomify API token is not defined"}
            hint = {}

            result = before_send(event_message, hint)
            self.assertIsNone(result, "Configuration error log message should be filtered from Sentry")

            # Test with 'logentry.formatted' field (alternative format)
            event_logentry = {"logentry": {"formatted": "Configuration error: missing required field"}}

            result = before_send(event_logentry, hint)
            self.assertIsNone(result, "Configuration error logentry should be filtered from Sentry")

            # Test that non-configuration error messages are NOT filtered
            event_other = {"message": "Some other error occurred"}

            result = before_send(event_other, hint)
            self.assertIsNotNone(result, "Non-configuration error messages should be sent to Sentry")

    def test_sentry_allows_generation_errors(self):
        """
        Test that SBOMGenerationError is NOT filtered from Sentry.
        This represents tool/system bugs that should be tracked.
        """
        initialize_sentry()

        client = sentry_sdk.get_client()

        if client and client.options.get("before_send"):
            before_send = client.options["before_send"]

            event = {"exception": {"values": [{"type": "SBOMGenerationError"}]}}
            hint = {
                "exc_info": (
                    SBOMGenerationError,
                    SBOMGenerationError("Test generation error"),
                    None,
                )
            }

            result = before_send(event, hint)
            self.assertIsNotNone(result, "SBOMGenerationError should be sent to Sentry")
            self.assertEqual(result, event)

    @patch.dict(
        os.environ,
        {
            "TELEMETRY": "true",  # Enable Sentry for this test
            "SENTRY_DSN": MOCK_SENTRY_DSN,
            "GITHUB_ACTIONS": "true",
            "GITHUB_REPOSITORY": "owner/test-repo",
            "GITHUB_WORKFLOW": "Test Workflow",
            "GITHUB_ACTION": "test-action",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_SHA": "abc123def456789",
            "GITHUB_RUN_ID": "12345",
            "GITHUB_RUN_NUMBER": "42",
            "GITHUB_REPOSITORY_VISIBILITY": "public",
        },
        clear=True,
    )
    def test_sentry_github_context_public_repo(self):
        """
        Test that GitHub context is properly set in Sentry for public repos.
        This ensures we can track which repo and workflow triggered errors.
        """
        clear_sentry_state()
        initialize_sentry()

        client = sentry_sdk.get_client()

        # Verify the release is set with the action version
        self.assertEqual(client.options.get("release"), f"sbomify-action@{SBOMIFY_VERSION}")

        # Capture an event to verify tags and context
        captured_event = None

        def capture_event(event, hint):
            nonlocal captured_event
            captured_event = event
            return event

        # Replace before_send to capture the event
        original_before_send = client.options.get("before_send")
        client.options["before_send"] = lambda event, hint: capture_event(
            original_before_send(event, hint) if original_before_send else event, hint
        )

        # Trigger a test event
        try:
            raise SBOMGenerationError("Test exception for context verification")
        except Exception:
            sentry_sdk.capture_exception()

        # Verify the event was captured
        self.assertIsNotNone(captured_event, "Event should have been captured")

        # Verify CI tags are present for public repos
        tags = captured_event.get("tags", {})
        self.assertEqual(tags.get("ci.repository"), "owner/test-repo")
        self.assertEqual(tags.get("ci.workflow"), "Test Workflow")
        self.assertEqual(tags.get("ci.ref"), "refs/heads/main")
        self.assertEqual(tags.get("ci.sha"), "abc123d")  # Short SHA
        self.assertEqual(tags.get("action.version"), SBOMIFY_VERSION)
        self.assertEqual(tags.get("repo.public"), "True")
        self.assertEqual(tags.get("ci.platform"), "github-actions")

        # Verify CI context is present
        contexts = captured_event.get("contexts", {})
        ci_context = contexts.get("ci", {})
        self.assertEqual(ci_context.get("repository"), "owner/test-repo")
        self.assertEqual(ci_context.get("workflow"), "Test Workflow")
        self.assertEqual(ci_context.get("action"), "test-action")
        self.assertEqual(ci_context.get("ref"), "refs/heads/main")
        self.assertEqual(ci_context.get("sha"), "abc123def456789")
        self.assertEqual(ci_context.get("run_id"), "12345")
        self.assertEqual(ci_context.get("run_number"), "42")

    @patch.dict(
        os.environ,
        {
            "TELEMETRY": "true",  # Enable Sentry for this test
            "SENTRY_DSN": MOCK_SENTRY_DSN,
            "GITHUB_ACTIONS": "true",
            "GITHUB_REPOSITORY": "owner/private-repo",
            "GITHUB_WORKFLOW": "Secret Workflow",
            "GITHUB_ACTION": "secret-action",
            "GITHUB_REF": "refs/heads/feature/secret-feature",
            "GITHUB_SHA": "abc123def456789",
            "GITHUB_RUN_ID": "12345",
            "GITHUB_RUN_NUMBER": "42",
            "GITHUB_REPOSITORY_VISIBILITY": "private",
        },
        clear=True,
    )
    def test_sentry_github_context_private_repo(self):
        """
        Test that GitHub context is NOT sent for private repos (privacy protection).
        This ensures sensitive repo names, workflows, and branches aren't leaked.
        """
        clear_sentry_state()
        initialize_sentry()

        client = sentry_sdk.get_client()

        # Verify the release is set with the action version (always safe)
        self.assertEqual(client.options.get("release"), f"sbomify-action@{SBOMIFY_VERSION}")

        # Capture an event to verify tags and context
        captured_event = None

        def capture_event(event, hint):
            nonlocal captured_event
            captured_event = event
            return event

        # Replace before_send to capture the event
        original_before_send = client.options.get("before_send")
        client.options["before_send"] = lambda event, hint: capture_event(
            original_before_send(event, hint) if original_before_send else event, hint
        )

        # Trigger a test event
        try:
            raise SBOMGenerationError("Test exception for private repo")
        except Exception:
            sentry_sdk.capture_exception()

        # Verify the event was captured
        self.assertIsNotNone(captured_event, "Event should have been captured")

        # Verify CI tags are NOT present for private repos
        tags = captured_event.get("tags", {})
        self.assertIsNone(tags.get("ci.repository"), "Private repo name should not be sent")
        self.assertIsNone(tags.get("ci.workflow"), "Private workflow name should not be sent")
        self.assertIsNone(tags.get("ci.ref"), "Private branch name should not be sent")
        self.assertIsNone(tags.get("ci.sha"), "Private commit SHA should not be sent")
        self.assertEqual(tags.get("repo.public"), "False")
        self.assertEqual(tags.get("ci.platform"), "github-actions")

        # Verify action version is still present (not sensitive)
        self.assertEqual(tags.get("action.version"), SBOMIFY_VERSION)

        # Verify CI context is NOT present
        contexts = captured_event.get("contexts", {})
        ci_context = contexts.get("ci", {})
        self.assertEqual(ci_context, {}, "No CI context should be sent for private repos")

    def test_sentry_non_github_environment(self):
        """
        Test that GitHub context is NOT sent when running outside GitHub Actions.
        This handles local runs, Bitbucket Pipelines, GitLab CI, etc.
        """
        clear_sentry_state()

        # Initialize without any GitHub environment variables
        # but with telemetry enabled for this test
        with patch.dict(os.environ, {"TELEMETRY": "true", "SENTRY_DSN": MOCK_SENTRY_DSN}, clear=True):
            initialize_sentry()

            client = sentry_sdk.get_client()

            # Verify the release is set with the action version (always safe)
            self.assertEqual(client.options.get("release"), f"sbomify-action@{SBOMIFY_VERSION}")

            # Capture an event to verify tags and context
            captured_event = None

            def capture_event(event, hint):
                nonlocal captured_event
                captured_event = event
                return event

            # Replace before_send to capture the event
            original_before_send = client.options.get("before_send")
            client.options["before_send"] = lambda event, hint: capture_event(
                original_before_send(event, hint) if original_before_send else event, hint
            )

            # Trigger a test event
            try:
                raise SBOMGenerationError("Test exception outside GitHub Actions")
            except Exception:
                sentry_sdk.capture_exception()

            # Verify the event was captured
            self.assertIsNotNone(captured_event, "Event should have been captured")

            # Verify CI tags are NOT present
            tags = captured_event.get("tags", {})
            self.assertIsNone(tags.get("ci.repository"), "Repo name should not be sent outside CI")
            self.assertIsNone(tags.get("ci.workflow"), "Workflow name should not be sent outside CI")
            self.assertIsNone(tags.get("ci.ref"), "Branch name should not be sent outside CI")
            self.assertIsNone(tags.get("ci.sha"), "Commit SHA should not be sent outside CI")
            self.assertIsNone(tags.get("repo.public"), "Public repo tag not set outside CI")

            # CI platform should indicate unknown
            self.assertEqual(tags.get("ci.platform"), "unknown")
            # The platform is named additively, so saved searches keyed on
            # ci.platform:unknown keep matching while the detail is available.
            self.assertEqual(tags.get("ci.vendor"), "local")

            # Verify action version is still present (not sensitive)
            self.assertEqual(tags.get("action.version"), SBOMIFY_VERSION)

            # Verify CI context is NOT present
            contexts = captured_event.get("contexts", {})
            ci_context = contexts.get("ci", {})
            self.assertEqual(ci_context, {}, "No CI context should be sent outside CI/CD platforms")

    @patch.dict(
        os.environ,
        {
            "TELEMETRY": "true",  # Enable Sentry for this test
            "SENTRY_DSN": MOCK_SENTRY_DSN,
            "GITLAB_CI": "true",
            "CI_PROJECT_PATH": "group/test-project",
            "CI_PROJECT_VISIBILITY": "public",
            "CI_PIPELINE_SOURCE": "push",
            "CI_COMMIT_REF_NAME": "main",
            "CI_COMMIT_SHORT_SHA": "abc123d",
            "CI_PIPELINE_ID": "12345",
            "CI_JOB_NAME": "test-job",
        },
        clear=True,
    )
    def test_sentry_gitlab_public_project(self):
        """
        Test that GitLab CI context is properly set for public projects.
        """
        clear_sentry_state()
        initialize_sentry()

        client = sentry_sdk.get_client()

        # Verify the release is set with the action version
        self.assertEqual(client.options.get("release"), f"sbomify-action@{SBOMIFY_VERSION}")

        # Capture an event to verify tags and context
        captured_event = None

        def capture_event(event, hint):
            nonlocal captured_event
            captured_event = event
            return event

        original_before_send = client.options.get("before_send")
        client.options["before_send"] = lambda event, hint: capture_event(
            original_before_send(event, hint) if original_before_send else event, hint
        )

        try:
            raise SBOMGenerationError("Test exception in GitLab CI")
        except Exception:
            sentry_sdk.capture_exception()

        self.assertIsNotNone(captured_event, "Event should have been captured")

        # Verify GitLab CI tags are present for public projects
        tags = captured_event.get("tags", {})
        self.assertEqual(tags.get("ci.repository"), "group/test-project")
        self.assertEqual(tags.get("ci.pipeline_source"), "push")
        self.assertEqual(tags.get("ci.ref"), "main")
        self.assertEqual(tags.get("ci.sha"), "abc123d")
        self.assertEqual(tags.get("repo.public"), "True")
        self.assertEqual(tags.get("ci.platform"), "gitlab-ci")

        # Verify CI context is present
        contexts = captured_event.get("contexts", {})
        ci_context = contexts.get("ci", {})
        self.assertEqual(ci_context.get("project"), "group/test-project")
        self.assertEqual(ci_context.get("pipeline_source"), "push")
        self.assertEqual(ci_context.get("ref"), "main")
        self.assertEqual(ci_context.get("sha"), "abc123d")
        self.assertEqual(ci_context.get("pipeline_id"), "12345")
        self.assertEqual(ci_context.get("job_name"), "test-job")

    @patch.dict(
        os.environ,
        {
            "TELEMETRY": "true",  # Enable Sentry for this test
            "SENTRY_DSN": MOCK_SENTRY_DSN,
            "GITLAB_CI": "true",
            "CI_PROJECT_PATH": "group/private-project",
            "CI_PROJECT_VISIBILITY": "private",
            "CI_COMMIT_REF_NAME": "feature/secret",
        },
        clear=True,
    )
    def test_sentry_gitlab_private_project(self):
        """
        Test that GitLab CI context is NOT sent for private projects.
        """
        clear_sentry_state()
        initialize_sentry()

        client = sentry_sdk.get_client()
        captured_event = None

        def capture_event(event, hint):
            nonlocal captured_event
            captured_event = event
            return event

        original_before_send = client.options.get("before_send")
        client.options["before_send"] = lambda event, hint: capture_event(
            original_before_send(event, hint) if original_before_send else event, hint
        )

        try:
            raise SBOMGenerationError("Test exception in private GitLab project")
        except Exception:
            sentry_sdk.capture_exception()

        self.assertIsNotNone(captured_event, "Event should have been captured")

        # Verify CI tags are NOT present for private projects
        tags = captured_event.get("tags", {})
        self.assertIsNone(tags.get("ci.repository"), "Private project name should not be sent")
        self.assertIsNone(tags.get("ci.ref"), "Private branch name should not be sent")
        self.assertEqual(tags.get("repo.public"), "False")
        self.assertEqual(tags.get("ci.platform"), "gitlab-ci")

        # Verify CI context is NOT present
        contexts = captured_event.get("contexts", {})
        ci_context = contexts.get("ci", {})
        self.assertEqual(ci_context, {}, "No CI context should be sent for private projects")

    @patch.dict(
        os.environ,
        {
            "TELEMETRY": "true",  # Enable Sentry for this test
            "SENTRY_DSN": MOCK_SENTRY_DSN,
            "BITBUCKET_PIPELINE_UUID": "{12345678-1234-1234-1234-123456789012}",
            "BITBUCKET_REPO_FULL_NAME": "owner/repo",
            "BITBUCKET_BRANCH": "main",
            "BITBUCKET_COMMIT": "abc123def456789",
        },
        clear=True,
    )
    def test_sentry_bitbucket_pipelines(self):
        """
        Test that Bitbucket Pipelines context is NOT sent (no visibility API).
        For privacy, we treat all Bitbucket repos as private by default.
        """
        clear_sentry_state()
        initialize_sentry()

        client = sentry_sdk.get_client()
        captured_event = None

        def capture_event(event, hint):
            nonlocal captured_event
            captured_event = event
            return event

        original_before_send = client.options.get("before_send")
        client.options["before_send"] = lambda event, hint: capture_event(
            original_before_send(event, hint) if original_before_send else event, hint
        )

        try:
            raise SBOMGenerationError("Test exception in Bitbucket Pipelines")
        except Exception:
            sentry_sdk.capture_exception()

        self.assertIsNotNone(captured_event, "Event should have been captured")

        # Verify CI tags are NOT present (treating as private by default)
        tags = captured_event.get("tags", {})
        self.assertIsNone(tags.get("ci.repository"), "Bitbucket repo name should not be sent")
        self.assertIsNone(tags.get("ci.ref"), "Bitbucket branch name should not be sent")
        self.assertEqual(tags.get("repo.public"), "False")
        self.assertEqual(tags.get("ci.platform"), "bitbucket-pipelines")

        # Verify CI context is NOT present
        contexts = captured_event.get("contexts", {})
        ci_context = contexts.get("ci", {})
        self.assertEqual(ci_context, {}, "No CI context should be sent for Bitbucket (no visibility API)")

    @patch.dict(
        os.environ,
        {
            # clear=True wipes setUp's patch, so both of these have to be
            # restated here or initialize_sentry runs with telemetry defaulting
            # to on and the production DSN it falls back to. Its six siblings
            # above restate them; this one did not, and for a month it was the
            # only thing in the live project still reporting a test exception.
            "TELEMETRY": "true",
            "SENTRY_DSN": MOCK_SENTRY_DSN,
            "TEAMCITY_VERSION": "2024.12",
            "BUILD_VCS_NUMBER": "abc123def4567890abc123def4567890abc123de",
            "TEAMCITY_PROJECT_NAME": "MyProject",
            "TEAMCITY_BUILDCONF_NAME": "Build",
        },
        clear=True,
    )
    def test_sentry_teamcity(self):
        """
        Test that TeamCity context is NOT sent (no visibility API).
        TeamCity is overwhelmingly on-premises, so we treat all repos as
        private by default -- same reasoning as Bitbucket.
        """
        clear_sentry_state()
        initialize_sentry()

        client = sentry_sdk.get_client()
        captured_event = None

        def capture_event(event, hint):
            nonlocal captured_event
            captured_event = event
            return event

        original_before_send = client.options.get("before_send")
        client.options["before_send"] = lambda event, hint: capture_event(
            original_before_send(event, hint) if original_before_send else event, hint
        )

        try:
            raise SBOMGenerationError("Test exception in TeamCity")
        except Exception:
            sentry_sdk.capture_exception()

        self.assertIsNotNone(captured_event, "Event should have been captured")

        tags = captured_event.get("tags", {})
        self.assertIsNone(tags.get("ci.repository"), "TeamCity project name should not be sent")
        self.assertIsNone(tags.get("ci.ref"), "TeamCity branch name should not be sent")
        self.assertEqual(tags.get("repo.public"), "False")
        self.assertEqual(tags.get("ci.platform"), "teamcity")

        contexts = captured_event.get("contexts", {})
        ci_context = contexts.get("ci", {})
        self.assertEqual(ci_context, {}, "No CI context should be sent for TeamCity (no visibility API)")

    @patch.dict(os.environ, {}, clear=True)
    def test_an_empty_environment_still_cannot_reach_the_live_project(self):
        """The fallback DSN is real; the transport under test is not.

        initialize_sentry falls back to the production DSN when SENTRY_DSN is
        unset, and that is the shipped behaviour -- a user who installs the
        action and sets nothing should get telemetry. What must not follow is
        that forgetting the variable in a test sends the test's own exceptions
        to that project, which is exactly what happened here.

        So this asserts the guard rather than the DSN: whatever init decides,
        the envelope stops in this process. The transport is checked before
        anything is captured, so a regression fails here rather than shipping
        the exception it was about to raise.
        """
        clear_sentry_state()
        initialize_sentry()

        client = sentry_sdk.get_client()
        self.assertIsInstance(client.transport, NoNetworkTransport)

        try:
            raise SBOMGenerationError("Stays in the process")
        except SBOMGenerationError:
            sentry_sdk.capture_exception()

        # Captured, and captured *here*: the filter still ran and still let a
        # generation error through, so the assertion those tests make is not
        # quietly passing because nothing happens any more.
        self.assertEqual(len(client.transport.envelopes), 1)

    def test_logged_errors_still_become_sentry_events(self):
        """
        sentry-sdk 3 dropped LoggingIntegration from the defaults and changed
        its event_level default to None. Without registering it explicitly a
        caught-and-logged failure (``logger.error(...)``) never reaches Sentry,
        and the log-record filters in before_send never run.
        """
        clear_sentry_state()
        initialize_sentry()

        integration = sentry_sdk.get_client().integrations.get("logging")
        self.assertIsNotNone(integration, "LoggingIntegration must be registered")
        event_handler = integration._event_handler
        self.assertIsNotNone(event_handler, "logged errors must be captured as events")
        self.assertEqual(event_handler.level, logging.ERROR)

    def test_log_records_are_not_sent_as_sentry_logs(self):
        """
        sentry-sdk 3's LoggingIntegration ships every INFO+ record as a Sentry
        Log by default. Those uploads bypass before_send, so user-error and
        auth-failure records it drops would still leave the runner that way.
        """
        clear_sentry_state()
        initialize_sentry()

        integration = sentry_sdk.get_client().integrations.get("logging")
        self.assertIsNone(integration._logs_handler, "log records must not be sent as Sentry Logs")

        client = sentry_sdk.get_client()
        logging.getLogger("sbomify_action").warning("Configuration error: no SBOM file found")
        client.flush()
        sent = [item.type for envelope in client.transport.envelopes for item in envelope.items]
        self.assertNotIn("log", sent)

    def _sent(self) -> tuple[list[dict], str]:
        """Every event of this test, and all that went out as one string."""
        client = sentry_sdk.get_client()
        client.flush()
        envelopes = client.transport.envelopes
        events = [item.get_event() for envelope in envelopes for item in envelope.items]
        return [event for event in events if event], "".join(repr(envelope.serialize()) for envelope in envelopes)

    def test_nothing_from_the_scanned_project_is_sent(self):
        """Command line, tool output, error text and earlier log lines can all hold secrets."""
        argv = ["sbomify-action", "--token", "canary-argv"]
        with patch("sys.argv", argv), patch("socket.gethostname", return_value="canary-host"):
            clear_sentry_state()
            initialize_sentry()

            logger = logging.getLogger("sbomify_action")
            logger.info("canary-breadcrumb")
            log_command_error("cdxgen", "npm error //registry.example/:_authToken=canary-stderr", "canary-stdout")
            logger.error("Failed to read %s", "canary-log", extra={"detail": "canary-extra"})
            try:
                try:
                    raise ValueError("canary-cause")
                except ValueError as cause:
                    raise SBOMGenerationError("canary-exception") from cause
            except SBOMGenerationError:
                logger.exception("canary-logged")
                sentry_sdk.capture_exception()

        events, sent = self._sent()
        self.assertNotIn("canary", sent)
        self.assertNotIn(os.getcwd(), sent)

        # What is left still says which failure it was, and where.
        tool, log, exception = events
        self.assertEqual(tool["logentry"], {"message": "cdxgen failed"})
        self.assertEqual(tool["fingerprint"][:2], ["tool-error", "cdxgen"])
        self.assertIn("test_nothing_from_the_scanned_project_is_sent", log["logentry"]["message"])
        self.assertEqual([v["type"] for v in exception["exception"]["values"]], ["ValueError", "SBOMGenerationError"])
        frame = exception["exception"]["values"][-1]["stacktrace"]["frames"][-1]
        self.assertEqual(frame["function"], "test_nothing_from_the_scanned_project_is_sent")
        self.assertGreater(frame["lineno"], 0)
        self.assertEqual(exception["tags"]["action.version"], SBOMIFY_VERSION)

    @patch.dict(os.environ, {"SENTRY_ENVIRONMENT": "acme-staging"})
    def test_the_projects_environment_name_goes_only_to_its_own_sentry(self):
        """The variable belongs to the scanned project's application."""
        clear_sentry_state()
        initialize_sentry()  # setUp configures a DSN, as a user with a Sentry project does
        self.assertEqual(sentry_sdk.get_client().options["environment"], "acme-staging")

        del os.environ["SENTRY_DSN"]
        initialize_sentry()  # no event is captured from here on
        self.assertEqual(sentry_sdk.get_client().options["environment"], "production")
        sentry_sdk.init()

    def test_requests_carry_no_tracing_headers(self):
        """The SDK's defaults add its own headers to every request, whoever it goes to."""
        clear_sentry_state()
        initialize_sentry()
        self.assertNotIn("stdlib", sentry_sdk.get_client().integrations)

    @patch.dict(os.environ, {"TELEMETRY": "false"}, clear=True)
    def test_sentry_telemetry_disabled(self):
        """
        Test that Sentry can be completely disabled via TELEMETRY=false.
        This gives users full control over telemetry.
        """
        # Close any existing Sentry client and create a fresh one
        sentry_sdk.get_client().close()
        # Force creation of a new disabled client
        sentry_sdk.init()

        # Get the initial state
        client_before = sentry_sdk.get_client()
        release_before = client_before.options.get("release")

        # This should return early without initializing Sentry
        initialize_sentry()

        # Get the client after (should be same/unchanged)
        client_after = sentry_sdk.get_client()
        release_after = client_after.options.get("release")

        # Verify the release was not changed (telemetry should not have initialized)
        self.assertEqual(release_before, release_after, "Release should not change when telemetry is disabled")

        # Verify the release is not our custom release string
        self.assertNotEqual(
            release_after,
            f"sbomify-action@{SBOMIFY_VERSION}",
            "Custom release should not be set when telemetry is disabled",
        )


if __name__ == "__main__":
    unittest.main()
