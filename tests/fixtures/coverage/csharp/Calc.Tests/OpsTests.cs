using Xunit;

namespace Calc.Tests;

public class OpsTests
{
    [Fact]
    public void TestedAdds() => Assert.Equal(9, Ops.Tested(1));
}
