"""The colours of a public corridor at night and by day: limewashed walls with a green dado, and an exit sign at the end."""

NIGHT = "#0f1413"
LIMEWASH = "#f3f1e9"
DADO = "#6a9c84"
DADO_SHADE = "#1f4a39"
EXIT = "#1fd98a"

# "card" is what a figure stands on in a README. A dark page is close to Night but never the same, so there it has none.
ON_DARK = {
    "ground": NIGHT, "card": "none", "ink": LIMEWASH, "quiet": "#93a09a", "rule": "#2c3833",
    "lamp": EXIT, "yours": EXIT, "yours_text": EXIT, "yours_glint": "#c9ffe6", "theirs_glint": "#a9b3ad",
    "ceiling": "#121a17", "floor": "#0b100e", "left": "#202a26", "right": "#161e1b",
    "left_dado": DADO_SHADE, "right_dado": "#163528", "exit": "#eafff4",
}
ON_LIGHT = {
    "ground": LIMEWASH, "card": LIMEWASH, "ink": NIGHT, "quiet": "#5f6b65", "rule": "#cfcdc0",
    "lamp": NIGHT, "yours": "#00a868", "yours_text": "#007a4c", "yours_glint": "#7ff0bd", "theirs_glint": "#6d7a74",
    "ceiling": "#dadecf", "floor": "#9b9f92", "left": "#f1f0e4", "right": "#c9cec0",
    "left_dado": DADO, "right_dado": "#477a64", "exit": "#e2ffb8",
}
