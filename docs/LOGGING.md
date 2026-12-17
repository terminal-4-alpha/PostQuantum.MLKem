# Output and logging policy

The build enforces three rules, through the Roslyn banned-API analyzer (`RS0030`, an error because warnings are errors):

| Rule | Where | Enforced by |
|---|---|---|
| No `System.Console`, no `System.Diagnostics.Trace`, no `Debug.Write*`/`Debug.Print` | Every project in the repository | [`BannedSymbols.txt`](../BannedSymbols.txt), applied in `Directory.Build.props` (and explicitly in `tests/PackageSmokeTest`, which inherits no repository settings) |
| No logging and no telemetry: no `ILogger`, `ILoggerFactory`, `EventSource`, `ActivitySource` or `Meter` | The library (`src/PostQuantum.MLKem`) | [`BannedSymbols.Library.txt`](../src/PostQuantum.MLKem/BannedSymbols.Library.txt) |
| Applications log through `Microsoft.Extensions.Logging` | Samples and the package smoke test | Code review; there is no other way to produce output |

`Debug.Assert` stays allowed: it checks invariants in debug builds and writes nothing in release builds.

## Why the library does not log

- **Secrets.** A cryptographic library handles keys, seeds and shared secrets. Logging creates another path for them
  to leave the process, through a careless message, an exception's state or a structured-logging property.
- **Side channels.** Log volume and timing that depend on the code path (for example, implicit rejection in
  decapsulation) could reveal what constant-time code hides.
- **Dependencies.** A logging abstraction would be the package's first dependency.
- **Ownership.** Output belongs to the application. The library reports failures through exceptions
  (`CryptographicException` for invalid input, `ArgumentException` for caller errors), which the application can log
  with its own policy.

If observability is ever needed in the library, it needs a design review first, and at most an optional `ILogger`
limited to an explicit list of non-secret fields.

## How applications in this repository log

```csharp
// Disposing the factory flushes the console logger's background queue before the process exits.
using ILoggerFactory loggerFactory = LoggerFactory.Create(builder => builder.AddSimpleConsole(options =>
{
    options.SingleLine = true;
    options.ColorBehavior = LoggerColorBehavior.Disabled;
}));
ILogger logger = loggerFactory.CreateLogger("Sample");

logger.LogInformation("Decrypted {Length} bytes; matches the original: {Matches}", opened.Length, matches);
```

- **Message templates, not interpolated strings**, so properties stay structured.
- **Log names, sizes and outcomes; never keys, seeds, shared secrets or plaintext.** The samples report that a
  decryption matched instead of printing the decrypted text.
- **Errors go to standard error** in the command-line sample (`LogToStandardErrorThreshold = LogLevel.Error`).
- **Dispose the factory before exit**, or the last messages can be lost.

The package smoke test logs the line `… (X64, AVX2=True, AOT=True)`; the build scripts look for that text to confirm
the AVX2 Native AOT run, so keep it in the message.

## Adding a new project

Projects under the repository root get the Console ban automatically. A project that opts out of the repository's
`Directory.Build.props` (as the smoke test does) must add the analyzer and `BannedSymbols.txt` itself.
