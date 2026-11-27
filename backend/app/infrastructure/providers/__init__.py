"""Remote repository providers.

Only GitHub is supported (``RepositoryProviderName.GITHUB``). Assemble with a
:class:`~app.infrastructure.storage.snapshot.SnapshotManager`:

.. code-block:: python

    snapshots = SnapshotManager(settings)
    provider = GitHubProvider(settings, snapshots=snapshots)
"""

from app.infrastructure.providers.github import GitHubProvider
from app.infrastructure.providers.url import CANONICAL_HOST, GITHUB_WEB_HOSTS, parse_github_url

__all__ = ["CANONICAL_HOST", "GITHUB_WEB_HOSTS", "GitHubProvider", "parse_github_url"]
