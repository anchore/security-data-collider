import importlib
import logging
import shlex
import subprocess
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterator


def execute_command(cmd: str, **kwargs) -> str | bytes | None:
    stderr = kwargs.pop("stderr", subprocess.STDOUT)
    text = kwargs.pop("text", True)

    try:
        output = subprocess.check_output(shlex.split(cmd), stderr=stderr, text=text, **kwargs)
    except subprocess.CalledProcessError as e:
        logging.error(e.output)
        raise e
    return output

@contextmanager
def timer(message: str, logger: logging.Logger | None = None) -> Iterator[None]:
    # Iterator[None] because @contextmanager transforms a generator into a context manager,
    # but type checkers see the raw generator function
    if not logger:
        logger = logging.root

    start_time = time.time()
    try:
        yield
    except:
        raise
    finally:
        elapsed_time = time.time() - start_time
        logger.info(f"{message} took {elapsed_time:.2f} seconds")

def generator() -> str:
    application_name="anchore-security-data-collider"
    version = importlib.metadata.version(application_name)
    return f"{application_name}@{version}"

def git_last_modification_date(repo_root: str, path: str) -> datetime | None:
    """
    Get the last time a file was modified in git or else return the current date
    """
    try:
        modified_date = execute_command(f'git --no-pager log -1 --pretty="format:%cI" -- {path}', cwd=repo_root)
        return datetime.fromisoformat(modified_date).astimezone(UTC)
    except Exception as e:
        logging.warning(e)

    return datetime.now(tz=UTC)

def git_remote_origin_url(repo_root: str, remote: str = "origin") -> str:
    """
    Get the url for the remote
    """
    if not remote:
        remote = "origin"

    return execute_command(f"git remote get-url {remote}", cwd=repo_root).strip()

def git_current_commit_digest(repo_root: str) -> str:
    """
    Get the current commit digest for a git repo
    """
    return execute_command("git rev-parse HEAD", cwd=repo_root).strip()

def get_github_commit_url(repo_root, remote: str = "origin") -> str:
    if not remote:
        remote = "origin"

    github_repo_url = git_remote_origin_url(repo_root, remote)

    if github_repo_url.startswith("git@github.com:"):
        github_repo_url = github_repo_url.replace("git@github.com:", "https://github.com/")

    if not github_repo_url.startswith("https://github.com/"):
        raise ValueError(f"{github_repo_url} does not seem to be a GitHub repo")

    if github_repo_url.endswith(".git"):
        github_repo_url = github_repo_url.removesuffix(".git")

    github_repo_url = github_repo_url.rstrip("/")
    commit = git_current_commit_digest(repo_root)
    return f"{github_repo_url}/commit/{commit}"
