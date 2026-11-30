using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Threading;
using ZteModemGui;
using ZteModemGui.Models;
using ZteModemGui.ViewModels;
using ZteModemGui.Views;

if (args.Length == 3 && args[0] == "--ssh-local")
{
    var verifier = new SshVerifier(args[2]);
    var log = new Progress<string>(Console.WriteLine);
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
    int port = int.Parse(args[1]);
    await verifier.VerifyAsync("127.0.0.1", port, "temp", "secret", log, timeout.Token);
    if (!File.Exists(args[2])) throw new Exception("Authenticated host key was not saved");
    string saved = File.ReadAllText(args[2]);
    try
    {
        await verifier.VerifyAsync("127.0.0.1", port, "temp", "wrong", log, timeout.Token);
        throw new Exception("Incorrect SSH password accepted");
    }
    catch (Renci.SshNet.Common.SshAuthenticationException) { }
    try
    {
        await verifier.VerifyAsync("127.0.0.1", port, "temp", "secret", log, timeout.Token);
        throw new Exception("Changed SSH host key accepted");
    }
    catch (IOException e) when (e.Message.Contains("host key changed")) { }
    if (File.ReadAllText(args[2]) != saved) throw new Exception("Changed key overwrote trusted key");
    Console.WriteLine("PASS: real local SSH authentication, password rejection and changed host key rejection");
    return;
}

var vectors = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "TestVectors.json"))).RootElement;
void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
AppBuilder.Configure<App>().UseHeadless(new AvaloniaHeadlessPlatformOptions()).SetupWithoutStarting();
var window = new MainWindow();
foreach (string name in new[] { "FactoryPasswordInput", "PermanentPasswordInput", "ResultPasswordOutput" })
    Check(window.FindControl<TextBox>(name)!.PasswordChar == '\0', $"{name} must display plain text");
Check(!window.FindControl<TextBox>("FactoryPasswordInput")!.AcceptsReturn, "Single password input");
var checkboxVm = new MainViewModel(new CaptureClient());
window.DataContext = checkboxVm;
window.FindControl<CheckBox>("KnownCredentialsCheckbox")!.IsChecked = true;
Dispatcher.UIThread.RunJobs();
Check(checkboxVm.UseKnownCredentials, "Checking known credentials updates the ViewModel");
window.FindControl<ComboBox>("DeviceProfileSelector")!.SelectedItem = FactoryOptions.F1611A;
Dispatcher.UIThread.RunJobs();
Check(checkboxVm.IsF1611A && checkboxVm.Service == "ssh" && checkboxVm.TelnetPort == "22", "F1611A selector chooses SSH and port 22");
Check(!checkboxVm.CanPersist && checkboxVm.Persistence == "Temporary" && !checkboxVm.SetRegion198, "F1611A disables persistence and region changes");
checkboxVm.DeviceProfile = "Standard";
Check(checkboxVm.Service == "telnet" && checkboxVm.TelnetPort == "23" && checkboxVm.CanPersist, "Standard profile restores Telnet defaults");
Console.WriteLine("PASS: compiled XAML uses unmasked, single-line password fields");
// Remaining checks are async console tests and do not run a UI dispatcher loop.
SynchronizationContext.SetSynchronizationContext(null);
var bridge = Convert.FromHexString("0c014b40a9ca");
var mac = Convert.FromHexString("000729553557");
foreach (var (method, profile, field) in new[] { (2, "rerand34", "early"), (3, "rerand22", "rerand22"), (3, "rerand34", "rerand34") })
    Check(Convert.ToHexString(ProofPayload.Create(method, bridge, mac, profile)).Equals(vectors.GetProperty(field).GetString(), StringComparison.OrdinalIgnoreCase), $"Python proof parity: {field}");
var key = Convert.FromHexString("90888a447be9d250bfc0745bbde62b02e7ada1dd70415691");
Check(FactoryModeClient.Encrypt(key, Encoding.ASCII.GetBytes("A" + new string('B', 15))).Length == 16, "Aligned zero padding");
var encrypted = FactoryModeClient.Encrypt(key, Encoding.ASCII.GetBytes("FactoryMode.gch"));
Check(FactoryModeClient.Decrypt(key, encrypted.Concat(new byte[] { 1, 2 }).ToArray(), true) == "FactoryMode.gch", "Partial auth block");
Check(FactoryModeClient.ParseHandshake(7, Encoding.ASCII.GetBytes("newrand=11")).Index == 14, "AES slice index");
foreach (var bad in new[] { "newrand=60", "re_rand=11&8388608&abcdef", "unknown" })
{
    try { FactoryModeClient.ParseHandshake(0, Encoding.ASCII.GetBytes(bad)); throw new Exception("Malformed handshake accepted"); }
    catch (InvalidOperationException) { }
}
Console.WriteLine("PASS: Python proof vectors, AES padding, truncated auth and handshake validation");

foreach (var scenario in new[] {
    (1, "rerand34", "telnet", "open", "Temporary", false, false),
    (2, "rerand34", "telnet", "open", "Temporary", false, false),
    (3, "rerand22", "telnet", "open", "Temporary", true, false),
    (3, "rerand34", "telnet", "close", "Temporary", false, false),
    (3, "rerand34", "serial", "open", "Temporary", false, false),
    (3, "rerand34", "telnet", "open", "Temporary", false, false),
    (3, "rerand34", "ssh", "open", "Temporary", false, false),
    (3, "rerand22", "ssh", "open", "Temporary", false, false),
    (3, "rerand34", "ssh", "close", "Temporary", false, false),
    (3, "rerand34", "telnet", "open", "Permanent · restart service", false, false),
    (3, "rerand34", "telnet", "open", "Permanent · reboot", true, true) })
{
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
    var token = deadline.Token;
    using var telnet = new TcpListener(IPAddress.Loopback, 0);
    telnet.Start();
    int tp = ((IPEndPoint)telnet.LocalEndpoint).Port;
    using var reserve = new TcpListener(IPAddress.Loopback, 0);
    reserve.Start();
    int hp = ((IPEndPoint)reserve.LocalEndpoint).Port;
    reserve.Stop();
    using var http = new HttpListener();
    http.Prefixes.Add($"http://127.0.0.1:{hp}/");
    http.Start();
    var o = new FactoryOptions("127.0.0.1", hp, tp, ["wrong", "admin"], ["secret"], "00:07:29:55:35:57", "",
        scenario.Item3, scenario.Item4, scenario.Item5, "root", "Zte521", scenario.Item2, scenario.Item6, scenario.Item7, true,
        scenario.Item3 == "ssh" ? FactoryOptions.F1611A : "Standard");
    bool knownMode = scenario == (3, "rerand34", "telnet", "open", "Temporary", false, false);
    if (knownMode)
    {
        var optionsClient = new CaptureClient();
        var knownVm = new MainViewModel(optionsClient) { UseKnownCredentials = true, Host = "127.0.0.1",
            HttpPort = hp.ToString(), TelnetPort = tp.ToString(), Mac = "00:07:29:55:35:57" };
        await knownVm.RunCommand.ExecuteAsync(null);
        o = optionsClient.Options!;
        Check(o.Users[0] == "admin" && o.Passwords[0] == "admin", "Known mode starts with admin/admin");
    }
    var authAttempts = new List<string>();
    bool saved = false, applied = false, proofSeen = false;
    int telnetConnections = 0;
    int region = scenario.Item7 ? 100 : 198;
    var server = Task.Run(async () =>
    {
        byte[] sessionKey = [];
        int time = 0;
        while (!token.IsCancellationRequested)
        {
            var context = await http.GetContextAsync().WaitAsync(token);
            var request = context.Request;
            Check(request.Headers["Referer"] == "http://127.0.0.1/login.html", "Referer must exclude port");
            Check(!(request.UserAgent ?? "").Contains("python"), "User-Agent gate");
            using var body = new MemoryStream();
            await request.InputStream.CopyToAsync(body, token);
            byte[] bytes = body.ToArray(), reply = [];
            int status = 200;
            if (request.Url!.AbsolutePath == "/webFac")
            {
                string command = Encoding.ASCII.GetString(bytes);
                if (command == "SendSq.gch") status = 400;
                else if (command.StartsWith("SendSq.gch?rand="))
                {
                    int rand = int.Parse(Regex.Match(command, @"rand=(\d+)").Groups[1].Value);
                    int index = scenario.Item1 == 1 ? rand : (((0x1000193 * rand) & 63) ^ 11) % 60;
                    var pool = Convert.FromHexString(vectors.GetProperty($"pool{scenario.Item1}").GetString()!);
                    sessionKey = pool.Skip(index).Take(24).Select(b => (byte)(b ^ 0xA5)).ToArray();
                    reply = scenario.Item1 switch { 1 => [], 2 => Encoding.ASCII.GetBytes("newrand=11"),
                        _ => Encoding.ASCII.GetBytes("re_rand=11&123456&").Concat(bridge).ToArray() };
                }
                else Check(command == "RequestFactoryMode.gch", "Unexpected factory command");
            }
            else if (request.Url.AbsolutePath == "/webFacEntry")
            {
                using var aes = Aes.Create(); aes.Key = sessionKey;
                var plain = aes.DecryptEcb(bytes, PaddingMode.None);
                string command = Encoding.UTF8.GetString(plain).TrimEnd('\0');
                if (command.StartsWith("SendInfo.gch"))
                {
                    int count = scenario.Item1 == 2 ? 12 : scenario.Item2 == "rerand34" ? 34 : 22;
                    byte[] expected = Encoding.ASCII.GetBytes($"SendInfo.gch?info={count}|").Concat(Convert.FromHexString(vectors.GetProperty(scenario.Item1 == 2 ? "early" : scenario.Item2).GetString()!)).ToArray();
                    Check(plain.Take(expected.Length).SequenceEqual(expected), "Exact SendInfo bytes");
                    proofSeen = true;
                }
                else if (command.StartsWith("CheckLoginAuth"))
                {
                    authAttempts.Add(command);
                    Check(scenario.Item1 == 1 || proofSeen, "Proof before auth");
                    if (scenario.Item6) time = int.Parse(Regex.Match(command, @"time(\d+)&version61").Groups[1].Value);
                    else Check(command.Contains("version50"), "Legacy auth");
                    if (command.Contains("user=wrong") || knownMode && !command.EndsWith("&user=admin&pass=admin")) status = 401;
                    else reply = FactoryModeClient.Encrypt(sessionKey, Encoding.ASCII.GetBytes("FactoryMode.gch")).Concat(new byte[] { 1, 2 }).ToArray();
                }
                else if (command.StartsWith("SerialSlience")) Check(command == "SerialSlience.gch?action=open", "Serial control");
                else if (command == "FactoryMode.gch?close") { }
                else
                {
                    if (scenario.Item6) Check(int.Parse(Regex.Match(command, @"time(\d+)").Groups[1].Value) >= time, "Ordered auth times");
                    Check(command.EndsWith("mode=2&user=" + (scenario.Item5 == "Temporary" ? "notused" : "root")), "Requested Telnet account");
                    reply = FactoryModeClient.Encrypt(sessionKey, Encoding.ASCII.GetBytes("FactoryModeAuth.gch?user=temp&pass=secret"));
                }
            }
            context.Response.StatusCode = status;
            context.Response.ContentLength64 = reply.Length;
            await context.Response.OutputStream.WriteAsync(reply, token);
            context.Response.Close();
        }
    }, token);
    var telnetServer = Task.Run(async () =>
    {
        while (!token.IsCancellationRequested)
        {
            using var connection = await telnet.AcceptTcpClientAsync(token);
            telnetConnections++;
            using var stream = connection.GetStream();
            using var reader = new StreamReader(stream, Encoding.Latin1, leaveOpen: true);
            async Task Write(string s) => await stream.WriteAsync(Encoding.Latin1.GetBytes(s), token);
            // Include a negotiation sequence split between writes.
            await stream.WriteAsync(new byte[] { 255 }, token);
            await stream.WriteAsync(new byte[] { 251, 1 }, token);
            await Write("Login:");
            string? user = await reader.ReadLineAsync(token);
            await Write("Password:");
            string? pw = await reader.ReadLineAsync(token);
            Check(user == "temp" && pw == "secret" || user == "root" && pw == "Zte521", "Telnet credentials");
            await Write("#");
            while (await reader.ReadLineAsync(token) is { } cmd)
            {
                if (cmd == "reboot" || cmd == "sendcmd -pc kill 1234") { applied = true; break; }
                string output = cmd switch { "cat /userconfig/flag_type" => $"current : {region}", "sendcmd -pc show" => "telnetd running 1234", _ => "OK" };
                if (cmd == "upgradetest sfactoryconf 198") region = 198;
                if (cmd == "sendcmd 1 DB save") saved = true;
                await Write($"{cmd}\r\n{output}\r\n#");
            }
        }
    }, token);
    try
    {
        var ssh = new CaptureSshVerifier(scenario.Item2 == "rerand22");
        var result = await new FactoryModeClient(ssh).RunAsync(o, new Progress<string>(), token);
        Check(result.Message.Length > 0, "Result message");
        if (knownMode) Check(authAttempts.Count == 1 && authAttempts[0].EndsWith("&user=admin&pass=admin"), "Known mode verifies admin/admin without unrelated credential attempts");
        if (scenario.Item5 != "Temporary") Check(saved && applied, "Save before applying permanent mode");
        if (scenario.Item3 == "telnet" && scenario.Item4 == "open") Check(result.Username == (scenario.Item5 == "Temporary" ? "temp" : "root"), "Verified account returned");
        if (scenario.Item3 == "ssh")
        {
            Check(telnetConnections == 0 && !saved && !applied, "F1611A must not use Telnet or persistence");
            Check(ssh.Calls == (scenario.Item4 == "open" ? 1 : 0), "SSH verified only on open");
            if (scenario.Item4 == "open")
            {
                Check(result.Username == "temp" && result.Password == "secret", "SSH returned credentials preserved");
                Check(scenario.Item2 == "rerand22" ? result.Diagnostic.Contains("MAC proof fails") && result.Message.Contains("unverified") : result.Message.Contains("verified") && result.Diagnostic == "", "Failed SSH verification must not report success");
            }
        }
        Console.WriteLine($"PASS: method {scenario.Item1}, {scenario.Item2}, {scenario.Item3} {scenario.Item4}, {scenario.Item5}{(knownMode ? ", known admin/admin" : "")}");
    }
    finally
    {
        deadline.Cancel();
        http.Stop(); telnet.Stop();
        foreach (var task in new[] { server, telnetServer })
            try { await task; } catch (OperationCanceledException) { } catch (HttpListenerException) { } catch (SocketException) { }
    }
}
var vm = new MainViewModel(new CancelClient()) { FactoryUser = "admin", FactoryPassword = "secret" };
var execution = vm.RunCommand.ExecuteAsync(null);
vm.RunCommand.Cancel();
await execution;
Check(!vm.IsBusy && vm.Status.StartsWith("Cancelled"), "ViewModel cancellation resets busy state");
var invalid = new MainViewModel(new CancelClient()) { HttpPort = "invalid" };
await invalid.RunCommand.ExecuteAsync(null);
Check(invalid.Error.Contains("numeric") && !invalid.IsBusy, "Friendly validation error");
Console.WriteLine("PASS: ViewModel cancellation and validation");
var capture = new CaptureClient();
var custom = new MainViewModel(capture) { FactoryUser = "custom", FactoryPassword = "my password" };
Check(!custom.UseKnownCredentials, "Known credentials are opt-in");
await custom.RunCommand.ExecuteAsync(null);
Check(capture.Options!.Users.SequenceEqual(new[] { "custom" }) && capture.Options.Passwords.SequenceEqual(new[] { "my password" }), "Only manually entered account used");
var known = new MainViewModel(capture) { UseKnownCredentials = true };
await known.RunCommand.ExecuteAsync(null);
Check(capture.Options!.Users.Length == 11 && capture.Options.Passwords.Length == 13 && capture.Options.Passwords.Contains("admin"), "Known credentials used without manual inputs");
var empty = new MainViewModel(capture);
await empty.RunCommand.ExecuteAsync(null);
Check(empty.Error.Contains("Enter a factory username"), "Empty manual inputs rejected");
Console.WriteLine("PASS: manual credentials, opt-in known credentials and empty input validation");
var f1611aOptions = new FactoryOptions("127.0.0.1", 80, 22, ["admin"], ["secret"], "", "", "ssh", "open", "Temporary", "root", "secret", "rerand34", false, false, false, FactoryOptions.F1611A);
f1611aOptions.Validate();
foreach (var badOptions in new[] { f1611aOptions with { Service = "telnet" }, f1611aOptions with { Service = "serial" }, f1611aOptions with { Persistence = "Permanent · reboot" }, f1611aOptions with { SetRegion198 = true }, f1611aOptions with { DeviceProfile = "Standard" } })
{
    try { badOptions.Validate(); throw new Exception("Invalid F1611A settings accepted"); }
    catch (ArgumentException) { }
}
var parsed = FactoryModeClient.ParseFactoryCredentials("FactoryModeAuth.gch?user=temp&pass=secret");
Check(parsed == ("temp", "secret"), "Legacy response parses as service credentials");
foreach (var malformed in new[] { "FactoryModeAuth.gch?user=&pass=secret", "FactoryModeAuth.gch?user=temp&pass=", "wrong?user=temp&pass=secret" })
{
    try { FactoryModeClient.ParseFactoryCredentials(malformed); throw new Exception("Invalid SSH credentials accepted"); }
    catch (InvalidOperationException) { }
}
Console.WriteLine("PASS: F1611A temporary-only validation and credential parsing");
Console.WriteLine("All checks passed. No real modem accessed.");

sealed class CaptureSshVerifier(bool fail) : ISshVerifier
{
    public int Calls { get; private set; }
    public Task VerifyAsync(string host, int port, string user, string password, IProgress<string> log, CancellationToken token)
    {
        Calls++;
        if (user != "temp" || password != "secret" || host != "127.0.0.1") throw new Exception("Wrong SSH verification arguments");
        if (fail) throw new IOException("Simulated SSH credential rejection");
        return Task.CompletedTask;
    }
}

sealed class CancelClient : IFactoryModeClient
{
    public async Task<FactoryResult> RunAsync(FactoryOptions options, IProgress<string> log, CancellationToken token)
    { await Task.Delay(Timeout.Infinite, token); return new FactoryResult("Unexpected completion"); }
}

sealed class CaptureClient : IFactoryModeClient
{
    public FactoryOptions? Options { get; private set; }
    public Task<FactoryResult> RunAsync(FactoryOptions options, IProgress<string> log, CancellationToken token)
    { Options = options; return Task.FromResult(new FactoryResult("Verified", "temp", "visible")); }
}
