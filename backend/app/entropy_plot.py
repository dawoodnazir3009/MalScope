from base64 import b64encode
from io import BytesIO
from math import ceil
from threading import Lock


_render_lock = Lock()


def render_entropy_plot(blocks: list[dict]) -> str | None:
    """Render the same ordered byte blocks the interactive viewer displays."""
    if not blocks:
        return None

    from matplotlib.backends.backend_agg import FigureCanvasAgg
    from matplotlib.figure import Figure

    width = min(16, len(blocks))
    rows = ceil(len(blocks) / width)
    values = [block["entropy"] for block in blocks]
    values.extend([float("nan")] * (rows * width - len(values)))
    grid = [values[index:index + width] for index in range(0, len(values), width)]
    starts = range(0, rows, max(1, ceil(rows / 8)))
    ink = "#e1edf8"
    paper = "#17273d"

    with _render_lock, BytesIO() as output:
        figure = Figure(figsize=(6.8, 2.3 + rows * .13), dpi=140, facecolor=paper, layout="constrained")
        axes = figure.subplots()
        axes.set_facecolor("#26374b")
        image = axes.imshow(grid, cmap="viridis", interpolation="nearest", aspect="auto", vmin=0, vmax=8)
        axes.set_title("File entropy by block", color=ink, loc="left", fontsize=13, pad=10)
        axes.set_xlabel("Block position in row (zero-based)", color=ink)
        axes.set_xticks(range(0, width, max(1, ceil(width / 8))))
        axes.set_yticks(list(starts), [f"0x{blocks[row * width]['offset']:X}" for row in starts])
        axes.set_ylabel("Row start offset", color=ink)
        axes.tick_params(colors=ink, labelsize=8)
        for spine in axes.spines.values():
            spine.set_color("#6f8ba2")
        scale = figure.colorbar(image, ax=axes, ticks=[0, 2, 4, 6, 8], pad=.04)
        scale.set_label("Bits per byte", color=ink)
        scale.ax.tick_params(colors=ink)
        scale.outline.set_edgecolor("#6f8ba2")
        FigureCanvasAgg(figure).print_png(output)
        return b64encode(output.getvalue()).decode("ascii")
