/* No headers or runtime: the same fixture is compiled for i386 and x86-64. */
unsigned fold(const unsigned *p, unsigned x, unsigned y)
{
    return *p + 3 * x + y;
}
