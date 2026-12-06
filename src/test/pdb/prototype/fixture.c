/* PDB prototype fixture (#262): freestanding, no C runtime. */
struct point { int x; int y; struct point *next; };
enum color { RED, GREEN = 5, BLUE };
int global_counter = 7;
static int scale(struct point *p, int factor)
{
    int total = p->x * factor;
    total += p->y;
    return total;
}
int entry(void)
{
    struct point a = { 3, 4, 0 };
    enum color c = GREEN;
    global_counter += scale(&a, (int)c);
    return global_counter;
}
