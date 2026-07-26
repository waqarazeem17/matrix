"""Windowless launcher. Python puts this file's directory on sys.path, which is exactly
what the startup registry entry needs -- no working directory assumptions."""
from matrix.__main__ import main

main()
