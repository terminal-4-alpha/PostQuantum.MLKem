using System.Reflection;

namespace PostQuantum.MLKem.Tests;

/// <summary>
/// Guards the shape of the shipped library: what is public, what must stay internal (FIPS 203 §3.3), and the
/// "no floating-point arithmetic" requirement (§3.3), checked on the compiled assembly.
/// </summary>
public sealed class LibraryContractTests
{
    private static readonly Assembly Library = typeof(MLKemParameters).Assembly;

    [Fact]
    public void PublicSurface_IsExactlyTheDocumentedTypes()
    {
        string[] expected =
        [
            "PostQuantum.MLKem.MLKemDecapsulationKey",
            "PostQuantum.MLKem.MLKemEncapsulationKey",
            "PostQuantum.MLKem.MLKemKeyPair",
            "PostQuantum.MLKem.MLKemParameters",
            "PostQuantum.MLKem.MLKemReference",
        ];

        Assert.Equal(expected, Library.GetExportedTypes().Select(t => t.FullName!).Order());
    }

    [Fact]
    public void InternalAlgorithms_AreNotReachableByApplications()
    {
        // FIPS 203 §3.3 / §6: K-PKE and the *_internal algorithms are for testing only.
        var publicMembers = Library.GetExportedTypes()
            .SelectMany(t => t.GetMembers(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly))
            .Select(m => $"{m.DeclaringType!.Name}.{m.Name}")
            .ToArray();

        Assert.DoesNotContain(publicMembers, m => m.Contains("Internal", StringComparison.Ordinal));
        Assert.DoesNotContain(Library.GetExportedTypes(), t => t.Namespace!.EndsWith(".Internal", StringComparison.Ordinal));
    }

    [Fact]
    public void SecretHoldingTypes_AreDisposable_AndSealed()
    {
        Assert.True(typeof(IDisposable).IsAssignableFrom(typeof(MLKemDecapsulationKey)));
        Assert.True(typeof(IDisposable).IsAssignableFrom(typeof(MLKemKeyPair)));
        Assert.All(Library.GetExportedTypes().Where(t => !t.IsAbstract || !t.IsSealed), t => Assert.True(t.IsSealed, $"{t.Name} should be sealed"));
    }

    [Fact]
    public void Assembly_UsesNoFloatingPointTypes()
    {
        // §3.3: "Implementations of ML-KEM shall not use floating-point arithmetic". Checks every field, parameter,
        // return value and local variable in the compiled library (complements a source grep in the docs).
        Type[] floating = [typeof(float), typeof(double), typeof(decimal), typeof(Half)];
        const BindingFlags all = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;

        var offenders = new List<string>();
        foreach (Type type in Library.GetTypes())
        {
            offenders.AddRange(type.GetFields(all).Where(f => floating.Contains(f.FieldType)).Select(f => $"{type.Name}.{f.Name}"));

            foreach (MethodBase method in type.GetMethods(all).Cast<MethodBase>().Concat(type.GetConstructors(all)))
            {
                bool usesFloat =
                    method.GetParameters().Any(p => floating.Contains(p.ParameterType)) ||
                    (method is MethodInfo mi && floating.Contains(mi.ReturnType)) ||
                    (method.GetMethodBody()?.LocalVariables.Any(l => floating.Contains(l.LocalType)) ?? false);
                if (usesFloat)
                {
                    offenders.Add($"{type.Name}.{method.Name}");
                }
            }
        }

        Assert.Empty(offenders);
    }

    [Fact]
    public void Assembly_TargetsASupportedFramework()
    {
        string? framework = Library.GetCustomAttribute<System.Runtime.Versioning.TargetFrameworkAttribute>()?.FrameworkName;
        Assert.Matches(@"^\.NETCoreApp,Version=v1[01]\.0$", framework);
    }
}
