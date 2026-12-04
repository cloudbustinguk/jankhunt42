namespace Calc;

public static class Ops
{
    public static int Tested(int x)
    {
        var y = x + 1;
        y *= 2; // jh-added
        y += 5; // jh-added
        return y;
    }

    public static int Untested(int x)
    {
        var y = x - 1;
        y *= 3; // jh-added
        y += 7; // jh-added
        return y;
    }
}
