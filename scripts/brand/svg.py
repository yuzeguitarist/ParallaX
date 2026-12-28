"""Turn shapes into SVG, still or moving. Movement is written as SMIL, which also runs when a README shows the file as an image."""

import math

from letters import num

FRAME = 1 / 120
TOLERANCE = 1.0      # how far, in units of a 4000-wide picture, a moving point may stray from its true path


def polygon_path(shapes, x=0, y=0, scale=1):
    return "".join("M" + "L".join(f"{num(x + px * scale)} {num(y - py * scale)}" for px, py in s) + "Z" for s in shapes)


def document(width, height, body, label, view=None):
    left, top, w, h = view or (0, 0, width, height)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{num(width)}" height="{num(height)}" '
            f'viewBox="{num(left)} {num(top)} {num(w)} {num(h)}" role="img" aria-label="{label}">{body}</svg>\n')


def key_frames(samples):
    """The fewest of the samples (time, numbers) that straight lines can join without straying past TOLERANCE."""
    kept, todo = {0, len(samples) - 1}, [(0, len(samples) - 1)]
    while todo:
        first, last = todo.pop()
        (t0, a), (t1, b) = samples[first], samples[last]
        worst, where = TOLERANCE, None
        for i in range(first + 1, last):
            t, v = samples[i]
            u = (t - t0) / (t1 - t0)
            off = max(abs(p + (q - p) * u - r) for p, q, r in zip(a, b, v))
            if off > worst:
                worst, where = off, i
        if where is not None:
            kept.add(where)
            todo += [(first, where), (where, last)]
    return [samples[i] for i in sorted(kept)]


class Track:
    """One element's life: what it looks like at each instant, or None while it cannot be seen."""

    def __init__(self, look, duration):
        self.duration = duration
        self.samples = [(i * FRAME, look(i * FRAME)) for i in range(math.ceil(duration / FRAME))] + [(duration, look(0))]

    def animate(self, name, values, times, extra=""):
        marks = ";".join(f"{min(t / self.duration, 1):.5f}".rstrip("0").rstrip(".") for t in times)
        return (f'<animate attributeName="{name}" dur="{num(self.duration)}s" repeatCount="indefinite" '
                f'keyTimes="{marks}" values="{";".join(values)}"{extra}/>')

    def steps(self, name, state):
        """A property that jumps. state(value) gives its text at each sample."""
        changes = []
        for t, v in self.samples:
            s = state(v)
            if not changes or changes[-1][1] != s:
                changes.append((t, s))
        return self.animate(name, [s for _, s in changes], [t for t, _ in changes], ' calcMode="discrete"') if len(changes) > 1 else ""

    def visibility(self):
        return self.steps("visibility", lambda v: "hidden" if v is None else "visible")

    def keys(self):
        """Key frames over every visible stretch; while hidden the element waits in its next place."""
        runs, run = [], []
        for t, v in self.samples:
            if v is None:
                runs, run = runs + [run] if run else runs, []
            else:
                run.append((t, v))
        runs = runs + [run] if run else runs
        frames = [k for r in runs for k in key_frames(r)]
        head = [] if frames[0][0] == 0 else [(0, frames[0][1])]
        tail = [] if frames[-1][0] == self.duration else [(self.duration, frames[-1][1])]
        return head + frames + tail


def moving_polygon(track, fill, extra=""):
    frames = track.keys()
    points = [" ".join(f"{num(v[i])},{num(-v[i + 1])}" for i in range(0, len(v), 2)) for _, v in frames]
    return (f'<polygon fill="{fill}" points="{points[0]}">'
            f'{track.animate("points", points, [t for t, _ in frames])}{track.visibility()}{extra}</polygon>')


def moving_path(track, data, fill):
    frames = track.keys()
    shift = track.animate("transform", [f"{num(v[0])} 0" for _, v in frames], [t for t, _ in frames], ' type="translate"')
    return f'<path fill="{fill}" d="{data}">{shift.replace("<animate ", "<animateTransform ")}{track.visibility()}</path>'


def flat(shape):
    return [c for point in shape for c in point]

