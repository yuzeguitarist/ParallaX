"""The pictures: the logo files, the logo in motion, the route diagram and the array of passages."""

import motion
from letters import CAP, GLYPHS, PLAIN_X_LEFT, X_LEFT, big_x, num
from palette import EXIT, LIMEWASH, NIGHT
from passage import FAR, HEIGHT, WIDTH, WORD, planks, surfaces
from svg import Track, document, flat, moving_path, moving_polygon, polygon_path

MARK = [[(x + WIDTH / 2, y + HEIGHT / 2) for x, y in plank] for plank in planks()]


# --- the logo ---------------------------------------------------------------------------------------------------

def mark(x, y, height, fill):
    """The X on its own, standing on y."""
    return f'<path fill="{fill}" d="{polygon_path(MARK, x, y, height / HEIGHT)}"/>'


def word(x, y, height, fill, plain=False):
    """ParallaX standing on y. plain ends it with an ordinary X, for use beside the mark."""
    scale = height / CAP
    data = "".join(shape.path(x + left * scale, y, scale) for shape, left, _ in GLYPHS)
    data += big_x()[0].path(x + PLAIN_X_LEFT * scale, y, scale) if plain else polygon_path(MARK, x + X_LEFT * scale, y, scale)
    return f'<path fill="{fill}" d="{data}"/>'


def tile(x, y, size, ground, fill):
    height = size * 0.58
    return (f'<rect x="{num(x)}" y="{num(y)}" width="{num(size)}" height="{num(size)}" rx="{num(size * 0.224)}" fill="{ground}"/>'
            + mark(x + (size - height * WIDTH / HEIGHT) / 2, y + (size + height) / 2, height, fill))


def logos():
    """The still logos by file name. "dark" is drawn in Night for light grounds, "white" in Limewash for dark ones."""
    files, plain_word = {}, PLAIN_X_LEFT + big_x()[1]
    for name, ink in (("dark", NIGHT), ("white", LIMEWASH)):
        files[f"parallax-mark-{name}"] = document(WIDTH, HEIGHT, mark(0, HEIGHT, HEIGHT, ink), "ParallaX")
        files[f"parallax-wordmark-{name}"] = document(WORD, 724, word(0, 712, CAP, ink), "ParallaX")
        tall, gap = 960, 200
        beside = tall * WIDTH / HEIGHT + gap
        files[f"parallax-lockup-{name}"] = document(
            beside + plain_word, tall,
            mark(0, tall, tall, ink) + word(beside, (tall + CAP) / 2, CAP, ink, True), "ParallaX")
        tall, gap = 1500, 300
        files[f"parallax-stacked-{name}"] = document(
            plain_word, tall + gap + 712,
            mark((plain_word - tall * WIDTH / HEIGHT) / 2, tall, tall, ink) + word(0, tall + gap + CAP, CAP, ink, True), "ParallaX")
    return files


def icons():
    """The mark on a rounded tile, by file name."""
    return {f"parallax-icon-{name}": document(1024, 1024, tile(0, 0, 1024, ground, ink), "ParallaX")
            for name, ground, ink in (("night", NIGHT, LIMEWASH), ("exit", EXIT, NIGHT), ("limewash", LIMEWASH, NIGHT))}


# --- the logo in motion -----------------------------------------------------------------------------------------

def moving_logo(colours):
    """The whole film as one small file. Readers who ask for less motion get the word standing still."""
    lamp = Track(motion.lit, motion.END).steps("fill", lambda on: colours["lamp"] if on else colours["ink"])

    def letter(i):
        def look(t):
            left = motion.at(t)[0].get(i)
            return None if left is None else (left,)
        return moving_path(Track(look, motion.END), GLYPHS[i][0].path(0, CAP / 2), colours["ink"])

    def surface(name):
        def look(t):
            room = motion.at(t)[2]
            return None if room is None else flat(room[name])
        return moving_polygon(Track(look, motion.END), colours[name])

    def plank(i):
        def look(t):
            shapes = motion.at(t)[1]
            return None if shapes is None else flat(shapes[i])
        return moving_polygon(Track(look, motion.END), colours["ink"], lamp)

    body = ('<style>.still{display:none}@media(prefers-reduced-motion:reduce){.still{display:inline}.moving{display:none}}</style>'
            f'<g class="still">{word(-WORD / 2, CAP / 2, CAP, colours["ink"])}</g><g class="moving">'
            + "".join(surface(n) for n in surfaces()) + "".join(plank(i) for i in range(4))
            + "".join(letter(i) for i in range(len(GLYPHS))) + "</g>")
    wide, tall = WORD + 2 * 210, motion.SYMBOL * HEIGHT + 2 * 60
    return document(1000, 1000 * tall / wide, body, "ParallaX", (-wide / 2, -tall / 2, wide, tall))


# --- the routes -------------------------------------------------------------------------------------------------

ROUND = 7.0          # seconds from one caller to the same caller again
PULSE = 0.42         # length of a light on the plank, in depths of the door


def run_of_light(shape, start, inwards):
    """A light that runs along a plank at a steady pace. shape is mouth outer, mouth inner, far inner, far outer."""
    (ox, oy), (ix, iy), _, (fx, fy) = shape
    vx, vy = (fx - ox * FAR) / (1 - FAR), (fy - oy * FAR) / (1 - FAR)
    end, seconds = 1 / FAR - 1, 0.9

    def look(t):
        u = (t - start) / seconds
        if not 0 <= u < 1:
            return None
        head = u * (end + PULSE)
        near, far = max(head - PULSE, 0), min(head, end)
        if not inwards:
            near, far = end - far, end - near
        a, b = 1 / (1 + near), 1 / (1 + far)
        return [c for x, y, k in ((ox, oy, a), (ix, iy, a), (ix, iy, b), (ox, oy, b)) for c in (vx + (x - vx) * k, vy + (y - vy) * k)]
    return Track(look, ROUND)


def routes(colours, setter):
    """The mark as a map of the protocol: one line runs straight through the door, the other is bent away."""
    width, height, scale = 1600, 880, 0.98
    left, base = (width - WIDTH * scale) / 2, (height + HEIGHT * scale) / 2
    top = base - HEIGHT * scale
    floor_left, floor_right, ceiling_left, ceiling_right = [[(left + x * scale, y * scale - base) for x, y in p] for p in MARK]
    body = f'<rect width="{width}" height="{height}" fill="{colours["card"]}"/>'
    for shapes, who, start in (((floor_left, ceiling_right), "yours", 0.6), ((floor_right, ceiling_left), "theirs", 4.0)):
        fill = colours["yours"] if who == "yours" else colours["ink"]
        body += f'<path fill="{fill}" d="{polygon_path(shapes)}"/>'
        body += moving_polygon(run_of_light(shapes[0], start, True), colours[f"{who}_glint"])
        body += moving_polygon(run_of_light(shapes[1], start + 1.05, False), colours[f"{who}_glint"])
    door = ((ceiling_left[2][0] + ceiling_right[2][0]) / 2, -(floor_left[2][1] + ceiling_left[2][1]) / 2)
    body += setter.text("plx serve", door[0], door[1] - 6, "mono", 23, colours["quiet"], anchor="middle")
    body += setter.text(":443", door[0], door[1] + 32, "mono-medium", 36, colours["ink"], anchor="middle")

    edge = 64
    for y in (top + 1, base - 1):
        for a, b in ((edge, left), (left + WIDTH * scale, width - edge)):
            body += f'<path stroke="{colours["rule"]}" stroke-width="2" d="M{num(a)} {num(y)}H{num(b)}"/>'
    corners = (
        ("start", top + 58, "The real website", ("the origin’s own TLS session,", "certificate and page"), "ink"),
        ("end", top + 58, "Where you were going", ("post-quantum tunnel,", "ML-KEM-1024 and ML-DSA-87"), "yours_text"),
        ("start", base - 102, "Your client", ("plx client or parallax::embed,", "known by its ClientHello"), "yours_text"),
        ("end", base - 102, "Anyone else", ("probe, scanner or replay,", "same address, same port"), "ink"),
    )
    for anchor, y, title, lines, ink in corners:
        x = edge if anchor == "start" else width - edge
        body += setter.text(title, x, y, "medium", 44, colours[ink], -0.02, anchor)
        for i, line in enumerate(lines):
            body += setter.text(line, x, y + 46 + 34 * i, "mono", 24, colours["quiet"], -0.01, anchor)
    return document(width, height, body, "One address, two views. Your client's line runs straight through plx serve on port 443 to where "
                    "you were going. Anyone else's line is bent away to the real website.")


# --- the array --------------------------------------------------------------------------------------------------

def array(width, height, columns, rows, eye, colours, reach=0.3):
    """Many passages side by side, all seen by one eye. eye is in cells from the top left. Only the doors in front of
    it can be seen through; the rest show their walls. reach is how fast that falls off to the sides."""
    w, h = width / columns, height / rows
    door = f'width="{num(w)}" height="{num(h)}" viewBox="{num(-WIDTH / 2)} {num(-HEIGHT / 2)} {WIDTH} {HEIGHT}" preserveAspectRatio="none"'
    body = f'<rect width="{num(width)}" height="{num(height)}" fill="{colours["ground"]}"/>'
    for row in range(rows):
        for column in range(columns):
            ex, ey = (eye[0] - column - 0.5) * WIDTH * reach, (row + 0.5 - eye[1]) * HEIGHT * reach
            # A surface is seen only from its inner side.
            seen = {"ceiling": ey < HEIGHT / 2, "floor": ey > -HEIGHT / 2, "left": ex > -WIDTH / 2, "right": ex < WIDTH / 2}
            seen |= {"left_dado": seen["left"], "right_dado": seen["right"], "exit": True}
            cell = "".join(f'<path fill="{colours[n]}" d="{polygon_path([s])}"/>' for n, s in surfaces((ex, ey)).items() if seen[n])
            floor_left, floor_right, ceiling_left, ceiling_right = planks(eye=(ex, ey))
            lamps = [floor_left, floor_right] * seen["floor"] + [ceiling_left, ceiling_right] * seen["ceiling"]
            cell += f'<path fill="{colours["lamp"]}" d="{polygon_path(lamps)}"/>'
            body += f'<svg x="{num(column * w)}" y="{num(row * h)}" {door}>{cell}</svg>'
    return body


def social(colours, setter):
    """The card that other sites show beside a link, 1280 by 640."""
    body = array(1280, 640, 10, 5, (7.2, 2.4), colours)
    body += f'<rect x="0" y="256" width="768" height="384" fill="{colours["ground"]}"/>'
    body += word(64, 478, 124, colours["ink"])
    body += setter.text("Look like the web. Move like the web.", 66, 560, "regular", 33, colours["quiet"], -0.01)
    return document(1280, 640, body, "ParallaX. Look like the web. Move like the web.")
