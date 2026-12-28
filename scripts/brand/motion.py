"""The mark in motion, as a function of time.

The word loses its letters from both ends until its two l's are left. The l's turn past each other into an X, and where
they cross a way opens: the mark. The passage lights up, the eye looks about, and the X shrinks back to the end of the
word.

One movement runs through all of it. The word gathers speed and drops a letter each time it has covered another equal
share of its way, so the cuts come faster and faster. It arrives at full speed, and from there everything is a
critically damped spring, which takes that speed up without a stop and dies away without a bounce.

Coordinates start at the middle of the picture, y points up, and a capital is 700 tall.
"""

import math

from letters import CAP, GLYPHS, STEM, X_LEFT
from passage import EYE, FAR, HEIGHT, PLANK, WIDTH, WORD, planks, surfaces

AS_L = STEM / PLANK                # the size at which a plank is as wide as an l of the word
SYMBOL = 1.85                      # the size of the mark on its own, against a capital

X, L1, L2 = 7, 4, 5                # where the X and the two l's stand in the word
L_MIDDLE = (GLYPHS[L1][1] + GLYPHS[L2][1] + GLYPHS[L2][2]) / 2
L_SPREAD = ((WIDTH - 2 * PLANK) * AS_L - (GLYPHS[L2][1] - GLYPHS[L1][1] - GLYPHS[L1][2])) / 2
WAY = L_MIDDLE - WORD / 2          # how far the word slides to bring its l's to the middle
CUT = (X, 0, 6, 1, 2, 3)           # the order in which letters go

# The rhythm, in seconds.
REST = 2.6                         # the word stands still
RUN, GATHER = 0.56, 2.4            # the slide, whose distance grows as time to the power GATHER
TURN = REST + RUN
LIT = TURN + 0.62
WALK = 2.6                         # the passage stays lit while the eye looks about
FLICKER = ((LIT, LIT + 0.05), (LIT + 0.11, LIT + WALK))    # a corridor light starts with a blink
RETURN = LIT + WALK
END = RETURN + 1.4

# How quickly each spring settles, in seconds.
CATCH, SWING, OPEN, GROW, STEP, HOME = 0.05, 0.075, 0.075, 0.095, 0.12, 0.12


def gathered(t):
    """The share of its way the word has covered."""
    return min(max((t - REST) / RUN, 0.0), 1.0) ** GATHER


def spring(t, start, settle, speed=0.0):
    """From 0 towards 1, critically damped, setting off at the given speed per second."""
    s = max(t - start, 0.0) / settle
    return 1 - (1 + (1 - speed * settle) * s) * math.exp(-s)


def lit(t):
    return any(start <= t < stop for start, stop in FLICKER)


def eye(t):
    """Once the way is open the eye steps to where the mark puts it, wanders across the lit door, and comes back."""
    aside = spring(t, TURN + 0.2, STEP)
    away = math.sin(math.pi * min(max((t - LIT) / WALK, 0.0), 1.0)) ** 2
    return EYE[0] * aside - 230 * away, EYE[1] * aside - 95 * away


def cross(swing, opening, tall, eye):
    """The four planks on their way from the l's to the mark.

    swing turns the two l's round one upright axis, the way two bars standing one behind the other look to someone who
    walks round them: at 0 they are parallel, at 1 they cross. Each l is two planks lying on each other, one held at its
    foot and one at its head. opening draws the free end of each back along its own l, past the crossing, until it is as
    far away as in the mark; so a way opens in the middle. tall is half the height of an l."""
    radius, half = (WIDTH - PLANK) / math.sqrt(2), PLANK / 2
    reach, thin = (1 + FAR) * opening - 1, half * (1 - (1 - FAR) * opening)
    shapes = []
    for side in (-1, 1):
        foot, head = (side * radius * math.cos((swing + turn) * math.pi / 2) for turn in (-0.5, 0.5))
        middle, lean = (head + foot) / 2, (head - foot) / 2
        for end in (-1, 1):
            x, y = middle + end * lean, end * tall
            far_x, far_y = middle + reach * end * lean + (1 - FAR) * eye[0], reach * y + (1 - FAR) * eye[1]
            # All four run the same way round, so that they add up where they lie on each other.
            shapes.append([(x + end * half, y), (x - end * half, y), (far_x - end * thin, far_y), (far_x + end * thin, far_y)])
    return shapes


def scaled(shape, size, x):
    return [(x + px * size, py * size) for px, py in shape]


def at(t):
    """What can be seen: {letter: x}, the four planks (None while hidden), and the surfaces (None while dark)."""
    if t < TURN:
        gone = gathered(t)
        dropped = CUT[:int(gone * (len(CUT) + 1))]
        middle = WORD / 2 + WAY * gone
        spread = {L1: -L_SPREAD * gone, L2: L_SPREAD * gone}
        letters = {i: x - middle + spread.get(i, 0) for i, (_, x, _) in enumerate(GLYPHS) if i not in dropped}
        mark = None if X in dropped else [scaled(p, 1, X_LEFT + WIDTH / 2 - middle) for p in planks()]
        return letters, mark, None

    home = spring(t, RETURN, HOME)
    size = AS_L + (SYMBOL - AS_L) * spring(t, TURN, GROW)
    size += (1 - size) * home
    overrun = WAY * (GATHER / RUN) * (t - TURN) * math.exp(-(t - TURN) / CATCH)
    x = (X_LEFT + WIDTH / 2 - WORD / 2) * home - overrun
    letters = {i: x - WIDTH / 2 * size + left - X_LEFT for i, (_, left, _) in enumerate(GLYPHS) if home * (X + 1) >= X - i}
    swing, opening = spring(t, TURN, SWING, 0.6 / SWING), spring(t, TURN, OPEN)
    tall = HEIGHT / 2 + (CAP / AS_L - HEIGHT) / 2 * (1 - swing)      # an l is taller for its width than the door
    mark = cross(swing, opening, tall, eye(t))
    room = {n: scaled(p, size, x) for n, p in surfaces(eye(t)).items()} if lit(t) else None
    return letters, [scaled(p, size, x) for p in mark], room
