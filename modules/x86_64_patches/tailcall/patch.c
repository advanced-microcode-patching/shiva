#include <stdio.h>

int tail_demo(int a, int b)
{
	printf("I hooked tail_demo() :)\n");
	sleep(2);
	printf("Cool eh?\n");
	sleep(1);
	return 10;
}
