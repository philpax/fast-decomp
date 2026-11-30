extern unsigned fixture_bias;
extern unsigned fixture_step(unsigned value);

static const unsigned seed = 5;
/* Give the shared object an R_386_RELATIVE as well as its two imports. */
const unsigned *fixture_seed = &seed;

unsigned pic_fold(const unsigned *p, unsigned x, unsigned y)
{
    return fixture_step(*p + 3 * x + y) + fixture_bias;
}
