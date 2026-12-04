# PlatformIO extra script: the gcov runtime must also reach the linker of the native test
# program; build_flags only go to the compiler.
Import("env")  # noqa: F821  (provided by SCons)

env.Append(LINKFLAGS=["--coverage"])  # noqa: F821
