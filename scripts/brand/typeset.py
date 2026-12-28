"""Set small text as outlines, so that a figure looks the same on every machine.

The faces are Inter and JetBrains Mono, both under the SIL Open Font License. They only accompany the mark; the word
ParallaX itself is drawn in letters.py.
"""

from pathlib import Path

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.ttLib import TTFont

from letters import num

FILES = {"regular": "Inter_28pt-Regular.ttf", "medium": "Inter_28pt-Medium.ttf",
         "mono": "JetBrainsMono-Regular.ttf", "mono-medium": "JetBrainsMono-Medium.ttf"}


class Typesetter:
    """Sets the text of one drawing. Each letter's outline is written the first time it is needed and reused after that."""

    def __init__(self, folder):
        self.folder, self.faces, self.written = Path(folder), {}, set()

    def face(self, name):
        if name not in self.faces:
            font = TTFont(self.folder / FILES[name])
            self.faces[name] = font["head"].unitsPerEm, font.getGlyphSet(), font.getBestCmap()
        return self.faces[name]

    def text(self, line, x, y, face, size, fill, track=0, anchor="start"):
        """One line with its baseline at y. track is extra space per letter, in ems."""
        em, glyphs, names = self.face(face)
        outlines, letters, along = "", "", 0
        for c in line:
            glyph, key = glyphs[names[ord(c)]], f"{face}-{ord(c):x}"
            if key not in self.written:
                self.written.add(key)
                pen = SVGPathPen(glyphs)
                glyph.draw(pen)
                outlines += f'<path id="{key}" d="{pen.getCommands()}"/>'
            letters += f'<use href="#{key}" x="{num(along)}"/>' if c != " " else ""
            along += glyph.width + track * em
        scale = size / em
        x -= (along - track * em) * scale * {"start": 0, "middle": 0.5, "end": 1}[anchor]
        return (f"<defs>{outlines}</defs>" if outlines else "") + (
            f'<g fill="{fill}" transform="translate({num(x)} {num(y)}) scale({scale:.6g} {-scale:.6g})">{letters}</g>')
