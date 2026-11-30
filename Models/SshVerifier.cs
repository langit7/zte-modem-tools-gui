using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace ZteModemGui.Models;

public interface ISshVerifier
{
    Task VerifyAsync(string host, int port, string user, string password, IProgress<string> log, CancellationToken token);
}

public sealed class SshVerifier(string? hostStorePath = null) : ISshVerifier
{
    public async Task VerifyAsync(string host, int port, string user, string password, IProgress<string> log, CancellationToken token)
    {
        var path = hostStorePath ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ZteModemGui", "ssh-hosts.json");
        var hosts = File.Exists(path)
            ? JsonSerializer.Deserialize<Dictionary<string, string>>(await File.ReadAllTextAsync(path, token))
                ?? throw new IOException("SSH host key store is invalid.")
            : new Dictionary<string, string>();
        string endpoint = $"{host}:{port}";
        hosts.TryGetValue(endpoint, out string? knownKey);
        for (int attempt = 0; ; attempt++)
        {
            token.ThrowIfCancellationRequested();
            string? fingerprint = null;
            bool keyChanged = false;
            var keyboard = new KeyboardInteractiveAuthenticationMethod(user);
            keyboard.AuthenticationPrompt += (_, e) =>
            {
                foreach (var prompt in e.Prompts)
                    if (prompt.Request.Contains("password", StringComparison.OrdinalIgnoreCase))
                        prompt.Response = password;
            };
            var info = new ConnectionInfo(host, port, user,
                new PasswordAuthenticationMethod(user, password), keyboard) { Timeout = TimeSpan.FromSeconds(8) };
            using var ssh = new SshClient(info);
            ssh.HostKeyReceived += (_, e) =>
            {
                fingerprint = "SHA256:" + Convert.ToBase64String(SHA256.HashData(e.HostKey)).TrimEnd('=');
                keyChanged = knownKey is not null && knownKey != fingerprint;
                e.CanTrust = !keyChanged;
                log.Report($"SSH host key: {fingerprint}{(keyChanged ? " (changed; rejected)" : "")}");
            };
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(15));
            try
            {
                await ssh.ConnectAsync(deadline.Token);
                if (!ssh.IsConnected) throw new IOException("SSH authentication did not establish a connection.");
                log.Report($"SSH server: {ssh.ConnectionInfo.ServerVersion}");
                // Record first-use trust only after the generated account authenticates.
                if (knownKey is null && fingerprint is not null)
                {
                    hosts[endpoint] = fingerprint;
                    Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                    await File.WriteAllTextAsync(path, JsonSerializer.Serialize(hosts), token);
                    log.Report("SSH host key saved on first authenticated connection.");
                }
                log.Report("SSH password authentication verified. Shell privilege has not been tested.");
                return;
            }
            catch (Exception e) when (keyChanged && e is SshException)
            {
                throw new IOException($"SSH host key changed for {endpoint}. Check the device identity and the saved key in {path}.", e);
            }
            catch (SocketException) when (attempt < 2)
            {
                log.Report("SSH listener is not ready; retrying…");
                await Task.Delay(TimeSpan.FromSeconds(1), token);
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested)
            {
                throw new TimeoutException("SSH connection or authentication timed out.");
            }
        }
    }
}
