using System.Reflection;
using System.Reflection.Emit;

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
            "PostQuantum.MLKem.MLKemOneShot",
            "PostQuantum.MLKem.MLKemParameters",
        ];

        Assert.Equal(expected, Library.GetExportedTypes().Select(t => t.FullName!).Order());
    }

    [Fact]
    public void InternalAlgorithms_AreNotReachableByApplications()
    {
        // FIPS 203 §3.3 / §6: K-PKE and the *_internal algorithms are not for applications. Checked structurally, not
        // by name: no public entry point accepts caller-chosen randomness, and seed material enters only through the
        // §3.3 (item 1) stored-seed expansion, as one 64-byte private seed.
        MethodBase[] publicMethods = Library.GetExportedTypes()
            .SelectMany(t => t.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly)
                .Cast<MethodBase>()
                .Concat(t.GetConstructors(BindingFlags.Public | BindingFlags.Instance)))
            .ToArray();

        // 1. Algorithm inputs of KeyGen_internal / Encaps_internal (d, z, m) never appear as public parameters.
        string[] randomnessNames = ["d", "z", "m", "randomness", "message"];
        Assert.DoesNotContain(publicMethods.SelectMany(m => m.GetParameters()), p => randomnessNames.Contains(p.Name));

        // 2. Encapsulation never takes caller-provided input besides the (public) encapsulation key.
        foreach (MethodBase method in publicMethods.Where(m => m.Name.Contains("Encapsulate", StringComparison.Ordinal)))
        {
            Assert.All(
                method.GetParameters().Where(p => p.ParameterType == typeof(ReadOnlySpan<byte>) || p.ParameterType == typeof(byte[])),
                p => Assert.Equal("encapsulationKey", p.Name));
        }

        // 3. Exactly two entry points accept seed material, each as a single private seed.
        string[] seedEntryPoints = publicMethods
            .Where(m => m.GetParameters().Any(p => p.ParameterType == typeof(ReadOnlySpan<byte>) &&
                                                   p.Name!.Contains("seed", StringComparison.OrdinalIgnoreCase)))
            .Select(m => $"{m.DeclaringType!.Name}.{m.Name}({string.Join(", ", m.GetParameters().Select(p => p.Name))})")
            .Order()
            .ToArray();
        Assert.Equal(
            [
                "MLKemDecapsulationKey.ImportPrivateSeed(parameters, privateSeed)",
                "MLKemOneShot.GenerateKeyPairFromSeed(parameters, privateSeed)",
            ],
            seedEntryPoints);

        // 4. Nothing from the Internal namespace leaks into the public surface.
        Assert.DoesNotContain(Library.GetExportedTypes(), t => t.Namespace!.EndsWith(".Internal", StringComparison.Ordinal));
        Assert.DoesNotContain(
            publicMethods.SelectMany(m => m.GetParameters().Select(p => p.ParameterType).Append((m as MethodInfo)?.ReturnType ?? typeof(void))),
            t => t.Namespace?.EndsWith(".Internal", StringComparison.Ordinal) == true);
    }

    [Fact]
    public void SecretHoldingTypes_AreDisposable_AndSealed()
    {
        Assert.True(typeof(IDisposable).IsAssignableFrom(typeof(MLKemDecapsulationKey)));
        Assert.True(typeof(IDisposable).IsAssignableFrom(typeof(MLKemKeyPair)));
        Assert.All(Library.GetExportedTypes().Where(t => !t.IsAbstract || !t.IsSealed), t => Assert.True(t.IsSealed, $"{t.Name} should be sealed"));
    }

    [Fact]
    public void Assembly_UsesNoFloatingPointArithmetic()
    {
        // §3.3: "Implementations of ML-KEM shall not use floating-point arithmetic". Checks the compiled library:
        // every field, parameter, return value and local, plus the IL itself (float constants and conversions on the
        // evaluation stack, and calls to methods that take or return floating-point values).
        Assert.Empty(FloatingPointUses(Library));
    }

    [Fact]
    public void FloatingPointScanner_DetectsFloatsOnTheEvaluationStack()
    {
        // The scanner must catch what a signature check cannot: a float that only ever exists on the IL stack.
        List<string> hits = FloatingPointUses(typeof(FloatFixture).Assembly, typeof(FloatFixture));
        Assert.Contains(hits, h => h.Contains(nameof(FloatFixture.ScaleThroughDouble), StringComparison.Ordinal));
        Assert.Contains(hits, h => h.Contains(nameof(FloatFixture.CallsMathSqrt), StringComparison.Ordinal));
        Assert.DoesNotContain(hits, h => h.Contains(nameof(FloatFixture.IntegerOnly), StringComparison.Ordinal));
    }

    private static readonly Type[] FloatingTypes = [typeof(float), typeof(double), typeof(decimal), typeof(Half)];

    private static List<string> FloatingPointUses(Assembly assembly, params Type[] only)
    {
        const BindingFlags all = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;
        var offenders = new List<string>();
        foreach (Type type in only.Length > 0 ? only : assembly.GetTypes())
        {
            offenders.AddRange(type.GetFields(all).Where(f => IsFloating(f.FieldType)).Select(f => $"{type.Name}.{f.Name} (field)"));

            foreach (MethodBase method in type.GetMethods(all).Cast<MethodBase>().Concat(type.GetConstructors(all)))
            {
                string where = $"{type.Name}.{method.Name}";
                if (method.GetParameters().Any(p => IsFloating(p.ParameterType)) || (method is MethodInfo mi && IsFloating(mi.ReturnType)))
                {
                    offenders.Add($"{where} (signature)");
                }

                MethodBody? body = method.GetMethodBody();
                if (body is null)
                {
                    continue;
                }

                if (body.LocalVariables.Any(l => IsFloating(l.LocalType)))
                {
                    offenders.Add($"{where} (local)");
                }

                offenders.AddRange(ScanIl(method, body.GetILAsByteArray()!).Select(hit => $"{where} ({hit})"));
            }
        }

        return offenders;
    }

    private static bool IsFloating(Type type) =>
        FloatingTypes.Contains(type) || (type.HasElementType && IsFloating(type.GetElementType()!)) ||
        (type.IsGenericType && type.GetGenericArguments().Any(IsFloating));

    private static readonly Dictionary<short, OpCode> OpCodesByValue = typeof(OpCodes)
        .GetFields(BindingFlags.Public | BindingFlags.Static)
        .Select(f => (OpCode)f.GetValue(null)!)
        .ToDictionary(o => o.Value);

    private static readonly HashSet<short> FloatOpCodes =
    [
        OpCodes.Ldc_R4.Value, OpCodes.Ldc_R8.Value, OpCodes.Conv_R4.Value, OpCodes.Conv_R8.Value,
        OpCodes.Conv_R_Un.Value, OpCodes.Ckfinite.Value, OpCodes.Ldind_R4.Value, OpCodes.Ldind_R8.Value,
        OpCodes.Stind_R4.Value, OpCodes.Stind_R8.Value, OpCodes.Ldelem_R4.Value, OpCodes.Ldelem_R8.Value,
        OpCodes.Stelem_R4.Value, OpCodes.Stelem_R8.Value,
    ];

    /// <summary>Decodes the IL stream and reports float opcodes and calls whose signature involves floating point.</summary>
    private static IEnumerable<string> ScanIl(MethodBase method, byte[] il)
    {
        Type[]? typeArgs = method.DeclaringType!.IsGenericType ? method.DeclaringType.GetGenericArguments() : null;
        Type[]? methodArgs = method.IsGenericMethod ? method.GetGenericArguments() : null;
        int position = 0;
        while (position < il.Length)
        {
            short value = il[position] == 0xFE ? (short)(0xFE00 | il[position + 1]) : il[position];
            OpCode opCode = OpCodesByValue[value];
            position += opCode.Size;

            if (FloatOpCodes.Contains(opCode.Value))
            {
                yield return opCode.Name!;
            }

            if (opCode.OperandType == OperandType.InlineMethod)
            {
                MethodBase callee = method.Module.ResolveMethod(BitConverter.ToInt32(il, position), typeArgs, methodArgs)!;
                if (callee.GetParameters().Any(p => IsFloating(p.ParameterType)) || (callee is MethodInfo ci && IsFloating(ci.ReturnType)))
                {
                    yield return $"call {callee.DeclaringType?.Name}.{callee.Name}";
                }
            }

            position += opCode.OperandType switch
            {
                OperandType.InlineNone => 0,
                OperandType.ShortInlineBrTarget or OperandType.ShortInlineI or OperandType.ShortInlineVar => 1,
                OperandType.InlineVar => 2,
                OperandType.InlineI8 or OperandType.InlineR => 8,
                OperandType.InlineSwitch => 4 + 4 * BitConverter.ToInt32(il, position),
                _ => 4,
            };
        }
    }

    [Fact]
    public void Assembly_TargetsASupportedFramework()
    {
        string? framework = Library.GetCustomAttribute<System.Runtime.Versioning.TargetFrameworkAttribute>()?.FrameworkName;
        Assert.Matches(@"^\.NETCoreApp,Version=v1[01]\.0$", framework);
    }
}

/// <summary>Known-positive and known-negative inputs for the floating-point scanner.</summary>
internal static class FloatFixture
{
    public static int ScaleThroughDouble(int x) => (int)(x * 1.5);

    public static int CallsMathSqrt(int x) => (int)Math.Sqrt(x);

    public static int IntegerOnly(int x) => (x * 3) >> 1;
}
