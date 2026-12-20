"""Make deterministic, silent local clips and aligned labels from the downloaded datasets."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import subprocess
from zipfile import ZipFile

REPLAYS = [
    '20240823_194131.mp4', '20240823_194241.mp4', 'IMG_5915.MOV',
    'IMG_5987.MOV', 'VID_20240823_171603.mp4',
]
SCALE = 'scale=480:480:force_original_aspect_ratio=decrease:force_divisible_by=2'


def digest(payload):
    return hashlib.sha256(payload).hexdigest()


def encode(source, target, filters, *options):
    subprocess.run([
        'ffmpeg', '-nostdin', '-hide_banner', '-loglevel', 'error', '-y',
        '-i', str(source), '-map', '0:v:0', '-an', '-vf', filters, *options,
        '-c:v', 'libx264', '-threads', '2', '-pix_fmt', 'yuv420p',
        '-movflags', '+faststart', str(target),
    ], check=True)


def replay_entries(folder):
    for index, name in enumerate(REPLAYS, start=1):
        source = folder / 'input' / name
        target = folder / 'video' / f'replay-{index}.mp4'
        encode(source, target, f'fps=25/2,{SCALE}', '-t', '20')
        yield dict(id=target.stem, kind='display-replay', file=str(target),
                   source=name, sourceSha256=digest(source.read_bytes()))


def eye_labels(tags):
    labels = {}
    for line in tags.decode('ascii', errors='replace').splitlines():
        parts = line.split(':')
        if len(parts) >= 7 and parts[0].isdigit():
            # Outside a tagged blink is a reference negative. Ambiguous frames
            # within a blink are excluded unless both eyes are marked closed.
            labels[int(parts[0])] = (
                'closed' if parts[3] == parts[5] == 'C'
                else 'open' if parts[1] == '-1'
                else None
            )
    return labels


def blink_entries(folder):
    with ZipFile(folder / 'input' / 'eyeblink8.zip') as archive:
        for name in sorted(name for name in archive.namelist() if name.endswith('.avi')):
            source = folder / 'input' / f'blink-{name.split("/")[1]}.avi'
            media = archive.read(name)
            source.write_bytes(media)
            tags = archive.read(name.removesuffix('.avi') + '.tag')
            labels = eye_labels(tags)
            fps = subprocess.check_output([
                'ffprobe', '-v', 'error', '-select_streams', 'v:0',
                '-show_entries', 'stream=avg_frame_rate', '-of', 'csv=p=0', str(source),
            ], text=True).strip()
            numerator, denominator = map(int, fps.split('/'))
            positions = [
                math.floor(i * numerator * 2 / (25 * denominator) + 0.5)
                for i in range(250)
            ]
            select = f'gte(n,floor(selected_n*{numerator}*2/(25*{denominator})+0.5))'
            target = folder / 'video' / f'{source.stem}.mp4'
            encode(source, target, f"select='{select}',settb=1/1000,setpts=N*80,{SCALE}",
                   '-frames:v', '250', '-r', '25/2')
            yield dict(id=target.stem, kind='annotated-blink', file=str(target),
                       source=name, sourceSha256=digest(media), annotationSha256=digest(tags),
                       labels=[labels.get(i) for i in positions])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path, help='Evaluation directory containing the downloaded input/ files')
    folder = parser.parse_args().folder.resolve()
    (folder / 'video').mkdir(exist_ok=True)
    for label, entries in [('replay', replay_entries(folder)), ('blink', blink_entries(folder))]:
        (folder / f'{label}-inputs.json').write_text(json.dumps(list(entries), indent=2) + '\n')
