/*
 * Synthetic source for the PDB prototype (#262), published as fixture.dbg.c.
 * It stands in for the decompiled C that an export would write: its layout
 * and line numbers differ from fixture.c. A trailing "fixture.c:N" comment
 * marks the line that replaces line N of fixture.c in the line records.
 */

typedef struct point point;

struct point {
    int x;
    int y;
    point *next;
};

int global_counter;

int scale(point *p, int factor)
{                                                   /* fixture.c:6 */
    int total;

    total = p->x * factor;                          /* fixture.c:7 */
    total = total + p->y;                           /* fixture.c:8 */
    return total;                                   /* fixture.c:9 */
}

int entry(void)
{                                                   /* fixture.c:12 */
    point a;
    int c;

    a.x = 3;                                        /* fixture.c:13 */
    a.y = 4;
    a.next = (point *)0x0;
    c = 5;                                          /* fixture.c:14 */
    global_counter = global_counter + scale(&a, c); /* fixture.c:15 */
    return global_counter;                          /* fixture.c:16 */
}
