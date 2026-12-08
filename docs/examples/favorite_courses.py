"""List your favorite Canvas courses through canvas-proxy with canvasapi.

    pip install canvasapi
    export CANVAS_PROXY_URL=https://your-proxy-host
    export CANVAS_PROXY_TOKEN=...   # a Read-only personal token from /tokens/
    python favorite_courses.py

Needs a token issued with url:GET|/api/v1/users/self/favorites/courses, which
the Read-only tier requests. Tokens issued before a scope was added to a tier
don't carry it; make a new one.
"""
import os
import sys

from canvasapi import Canvas
from canvasapi.current_user import CurrentUser
from canvasapi.exceptions import CanvasException

proxy = os.environ.get("CANVAS_PROXY_URL")
token = os.environ.get("CANVAS_PROXY_TOKEN")
if not proxy or not token:
    sys.exit("Set CANVAS_PROXY_URL and CANVAS_PROXY_TOKEN (a personal token from /tokens/).")

canvas = Canvas(proxy, token)  # canvasapi appends /api/v1 itself

# canvas.get_current_user() fetches GET /users/self, which isn't among the
# tier's Canvas scopes. Build the CurrentUser without that request and read
# the profile endpoint (url:GET|/api/v1/users/:user_id/profile) instead.
me = CurrentUser.__new__(CurrentUser)
super(CurrentUser, me).__init__(canvas._Canvas__requester, {"id": "self"})
profile = me.get_profile()
print(f"Signed in as {profile['name']} ({profile['id']})\n")

try:
    courses = list(me.get_favorite_courses())  # GET /users/self/favorites/courses
    how = "favorites endpoint"
except CanvasException as e:
    # Fallback: the course list can flag favorites, but Canvas drops include[]
    # for scoped tokens unless the developer key has "Allow Include Parameters".
    print(f"Favorites endpoint refused ({e}); trying /courses?include[]=favorites\n")
    listed = list(canvas.get_courses(include=["favorites"]))
    if listed and not any(hasattr(c, "is_favorite") for c in listed):
        sys.exit("Canvas ignored include[]=favorites: turn on 'Allow Include "
                 "Parameters' for the developer key, or add the favorites scope.")
    courses = [c for c in listed if getattr(c, "is_favorite", False)]
    how = "course list"

for c in courses:
    print(f"{c.id:>8}  {getattr(c, 'course_code', ''):<20} {getattr(c, 'name', '')}")
print(f"\n{len(courses)} favorite course(s), via {how}")
