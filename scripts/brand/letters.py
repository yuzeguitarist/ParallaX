"""The letters of the name, drawn for this one word. Units: a capital is 700 tall, the baseline is 0, y points up."""

CAP = 700
X_HEIGHT = 512
STEM = 104    # upright strokes
BAR = 90      # level strokes, thinner so that they look the same weight
OVER = 11     # round shapes pass the line by this much to look level with flat ones


def num(v):
    """A coordinate to a hundredth of a unit, in its shortest form. Good up to 9999.99."""
    return f"{round(v, 2) + 0:.6g}"


class Outline:
    """A closed shape made of lines and cubic curves."""

    def __init__(self):
        self.steps = []

    def move(self, x, y):
        self.steps.append(("M", [(x, y)]))
        return self

    def line(self, *points):
        self.steps += [("L", [p]) for p in points]
        return self

    def curve(self, a, b, end):
        self.steps.append(("C", [a, b, end]))
        return self

    def close(self):
        self.steps.append(("Z", []))
        return self

    def path(self, x=0, y=0, scale=1):
        """SVG path data with the baseline at y; SVG's y points down."""
        return "".join(op + " ".join(f"{num(x + px * scale)} {num(y - py * scale)}" for px, py in pts)
                       for op, pts in self.steps)


def bowl(shape, x0, right, top, bottom):
    """A half-round from (x0, top) out to the right and back to (x0, bottom), or the reverse when top < bottom."""
    level, upright, middle = 0.61, 0.555, (top + bottom) / 2
    reach, half = right - x0, (top - bottom) / 2
    shape.curve((x0 + reach * level, top), (right, middle + half * (1 - upright)), (right, middle))
    shape.curve((right, middle - half * (1 - upright)), (x0 + reach * level, bottom), (x0, bottom))
    return shape


def big_p():
    right, foot, turn = 498, 266, 262
    shape = Outline().move(0, 0).line((0, CAP), (turn, CAP))
    bowl(shape, turn, right, CAP, foot).line((STEM, foot), (STEM, 0)).close()
    shape.move(STEM, foot + BAR).line((turn - 6, foot + BAR))
    bowl(shape, turn - 6, right - STEM - 2, foot + BAR, CAP - BAR).line((STEM, CAP - BAR)).close()
    return shape, right


def small_a():
    right, thin = 470, BAR - 6
    left = right - STEM + 2          # inner side of the stem
    top, inner = X_HEIGHT + OVER, X_HEIGHT + OVER - thin
    shape = Outline().move(right, 0).line((right, 334))
    shape.curve((right, 454), (388, top), (236, top)).curve((112, top), (34, 470), (24, 354)).line((126, 354))
    shape.curve((133, 408), (170, inner), (234, inner)).curve((318, inner), (left, 400), (left, 328)).line((left, 312))
    shape.curve((left - 46, 298), (262, 296), (196, 286)).curve((68, 267), (4, 242), (4, 140))
    shape.curve((4, 48), (72, -OVER), (174, -OVER)).curve((256, -OVER), (330, 24), (left, 94)).line((left, 0)).close()
    low = thin - OVER - 3
    shape.move(left, 232).line((left, 212)).curve((left, 122), (292, low), (202, low))
    shape.curve((142, low), (107, 98), (107, 146)).curve((107, 194), (142, 212), (208, 221))
    shape.curve((270, 229), (330, 226), (left, 232)).close()
    return shape, right


def small_r():
    right, stem, top = 312, STEM - 2, X_HEIGHT + OVER - 1
    under = X_HEIGHT - BAR + 13
    shape = Outline().move(0, 0).line((0, X_HEIGHT), (stem - 6, X_HEIGHT), (stem - 6, 430))
    shape.curve((stem + 20, 488), (stem + 74, top), (right - 58, top))
    shape.curve((right - 36, top), (right - 16, top - 2), (right, top - 6)).line((right, under - 7))
    shape.curve((right - 20, under - 2), (right - 42, under), (right - 64, under))
    shape.curve((stem + 48, under), (stem, 366), (stem, 272)).line((stem, 0)).close()
    return shape, right


def small_l():
    return Outline().move(0, 0).line((0, CAP), (STEM, CAP), (STEM, 0)).close(), STEM


def big_x():
    """The plain X, for places where the mark already stands beside the word."""
    width, shoulder, waist = 584, 24, 360
    foot, middle, side = STEM * 1.22, width / 2, STEM * 0.64
    return Outline().move(0, 0).line(
        (middle - side, waist), (shoulder, CAP), (shoulder + foot, CAP), (middle, waist + side * 1.36),
        (width - shoulder - foot, CAP), (width - shoulder, CAP), (middle + side, waist), (width, 0),
        (width - foot, 0), (middle, waist - side * 1.44), (foot, 0)).close(), width


# The seven letters before the X, each with the space before it, set so that the white between neighbours measures the same.
SPELLING = ((big_p, 0), (small_a, 8), (small_r, 80), (small_a, 4), (small_l, 80), (small_l, 88), (small_a, 52))


def spell():
    """The seven letters as (outline, x, width), and where the last of them ends."""
    placed, x = [], 0
    for draw, space in SPELLING:
        shape, width = draw()
        x += space
        placed.append((shape, x, width))
        x += width
    return placed, x


GLYPHS, _end = spell()
X_LEFT, PLAIN_X_LEFT = _end + 24, _end + 6    # the open X wants more room beside the a than the plain one
