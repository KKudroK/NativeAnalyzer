"""Core-only Linux x86-64 native ELF analysis alongside the Go backend."""

from .pipeline import analyze_native

__all__ = ["analyze_native"]
