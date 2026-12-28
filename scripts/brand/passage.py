"""The object behind the mark: a door-shaped passage with a plank along each of its four long edges.

The planks are parallel. From the side the near pair hides the far pair and reads as the "ll" of the name. From the
door all four run to one point and read as its X. Coordinates start at the middle of the door, y points up, and the
door is as tall as a capital letter.
"""

from letters import X_LEFT

WIDTH, HEIGHT = 600, 700
WORD = X_LEFT + WIDTH              # width of the whole word, whose last letter is the door
PLANK = 168
FAR = 1 / 4                        # size of the far end as seen from the door
EYE = (60, 70)                     # on the diagonal, so one line of sight stays straight and the other bends
DADO = 0.44                        # height of the painted lower wall


def along(eye, p, q):
    """What lies along the passage between the points p and q of the door: p, q, and their places at the far end."""
    (ex, ey), (px, py), (qx, qy) = eye, p, q
    return [p, q, (ex + (qx - ex) * FAR, ey + (qy - ey) * FAR), (ex + (px - ex) * FAR, ey + (py - ey) * FAR)]


def planks(eye=EYE):
    """The four planks: floor left, floor right, ceiling left, ceiling right."""
    a, b, inner = WIDTH / 2, HEIGHT / 2, WIDTH / 2 - PLANK
    return [along(eye, (side * a, y), (side * inner, y)) for y in (-b, b) for side in (-1, 1)]


def surfaces(eye=EYE):
    """The passage's flat surfaces from the door, by name, in the order to paint them. Each lies over the edge of the ones
    before it instead of meeting them, so the ground can never show through a join. The last one is the way out."""
    a, b, level = WIDTH / 2, HEIGHT / 2, eye[1]
    d = -b + DADO * HEIGHT
    left, right = along(eye, (-a, -b), (-a, b)), along(eye, (a, -b), (a, b))
    return {
        "ceiling": [(-a, -b), (a, -b), (a, b), (-a, b)], "floor": [(-a, -b), (a, -b), (a, level), (-a, level)],
        "left": left, "right": right,
        "left_dado": along(eye, (-a, -b), (-a, d)), "right_dado": along(eye, (a, -b), (a, d)),
        "exit": [left[3], right[3], right[2], left[2]],
    }
