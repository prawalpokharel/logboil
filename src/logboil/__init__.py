"""logboil: group log lines into templates with counts, rarest first."""

from .masking import mask
from .miner import Pattern, PatternMiner

__version__ = "0.1.0"
__all__ = ["Pattern", "PatternMiner", "mask", "__version__"]
