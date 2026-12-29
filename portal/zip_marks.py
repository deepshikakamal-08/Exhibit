"""Run as a separate process by the portal: python zip_marks.py <marks.csv> <output.zip>"""
import sys
import zipfile

source, target = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as z:
    z.write(source, "marks.csv")
