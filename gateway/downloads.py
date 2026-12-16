"""Canvas file download URLs, which live outside /api/.

Canvas serves file contents from routes like /files/:id/download and
/courses/:course_id/files/:id/download rather than under /api/v1. A scoped
developer key can still grant them (e.g. `url:GET|/files/:file_id/download`),
so the proxy mirrors these exact paths at its own root.

One pattern drives the URL route, the CORS check and redirect rewriting, so
the three cannot drift apart.
"""

import re

# Without the leading slash, as Django's re_path wants it.
DOWNLOAD_PATH = (
    r"(?:(?:courses|groups|users|assignments|assessment_questions)/[^/]+/)?"
    r"files/[^/]+/download/?"
)

DOWNLOAD_PATH_RE = re.compile(rf"^/{DOWNLOAD_PATH}$")


def is_download_path(path):
    """True for a Canvas file download path such as /files/12/download."""
    return DOWNLOAD_PATH_RE.match(path) is not None
