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
