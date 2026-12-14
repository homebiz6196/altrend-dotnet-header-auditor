using System.Net;
using System.Text;
using System.Text.RegularExpressions;
namespace HeaderAuditor;

record Finding(string Header, string Value, string Status, string Guidance);
static class Program
{
    [STAThread] static void Main() { ApplicationConfiguration.Initialize(); Application.Run(new Auditor()); }
}
class Auditor : Form
{
    readonly TextBox url = new() { Text = "https://example.com", Dock = DockStyle.Fill }, agent = new() { Text = "ALTREND-HeaderAuditor/1.2", Dock = DockStyle.Fill };
    readonly Button scan = new() { Text = "Analyze", AutoSize = true }, export = new() { Text = "Export HTML", AutoSize = true, Enabled = false };
    readonly CheckBox follow = new() { Text = "Follow redirects (same host / www)", AutoSize = true, Checked = true };
    readonly Label status = new() { Dock = DockStyle.Fill, Text = "Authorized targets only. Single-page assessment." };
    readonly DataGridView grid = new() { Dock = DockStyle.Fill, ReadOnly = true, AutoGenerateColumns = true, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill, AllowUserToAddRows = false, RowHeadersVisible = false, SelectionMode = DataGridViewSelectionMode.FullRowSelect };
    readonly TextBox raw = new() { Multiline = true, ReadOnly = true, Dock = DockStyle.Fill, ScrollBars = ScrollBars.Both, WordWrap = false };
    readonly TextBox detail = new() { Multiline = true, ReadOnly = true, Dock = DockStyle.Fill, ScrollBars = ScrollBars.Vertical };
    List<Finding> findings = new(); string context = "";
    public Auditor() { Text = "ALTREND .NET Header Auditor 1.2.0"; Width = 1250; Height = 780; MinimumSize = new Size(850, 550); StartPosition = FormStartPosition.CenterScreen; Font = new Font("Segoe UI", 10); BackColor = Color.White; var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4, Padding = new Padding(14) }; layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 40)); layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 38)); layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 90)); layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100)); var top = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 3 }; top.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100)); top.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize)); top.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize)); top.Controls.Add(url, 0, 0); top.Controls.Add(scan, 1, 0); top.Controls.Add(export, 2, 0); var opts = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 3 }; opts.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize)); opts.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100)); opts.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize)); opts.Controls.Add(new Label { Text = "User-Agent", AutoSize = true }, 0, 0); opts.Controls.Add(agent, 1, 0); opts.Controls.Add(follow, 2, 0); var tabs = new TabControl { Dock = DockStyle.Fill }; var results = new TabPage("Assessment"); var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal }; split.Panel1.Controls.Add(grid); split.Panel2.Controls.Add(detail); results.Controls.Add(split); var headers = new TabPage("Response headers / redirects"); headers.Controls.Add(raw); tabs.TabPages.Add(results); tabs.TabPages.Add(headers); layout.Controls.Add(top, 0, 0); layout.Controls.Add(opts, 0, 1); layout.Controls.Add(status, 0, 2); layout.Controls.Add(tabs, 0, 3); Controls.Add(layout); grid.BackgroundColor = Color.White; grid.SelectionChanged += (_, _) => { if (grid.CurrentRow?.DataBoundItem is Finding f) detail.Text = f.Header + "\r\n" + f.Value + "\r\n\r\n" + f.Guidance; }; grid.CellFormatting += (_, e) => { if (grid.Columns[e.ColumnIndex].Name == "Status") e.CellStyle.ForeColor = e.Value?.ToString() switch { "Configured" => Color.DarkGreen, "Missing" => Color.Firebrick, "Review" => Color.DarkOrange, _ => Color.SlateGray }; }; scan.Click += async (_, _) => await Analyze(); export.Click += (_, _) => Export(); }
    static bool Valid(Uri u) => (u.Scheme == "http" || u.Scheme == "https") && string.IsNullOrEmpty(u.UserInfo);
    static bool AllowedRedirect(Uri current, Uri next)
    {
        if (!Valid(next)) return false;
        bool same = current.IdnHost.Equals(next.IdnHost, StringComparison.OrdinalIgnoreCase);
        bool www = current.HostNameType == UriHostNameType.Dns && next.HostNameType == UriHostNameType.Dns && current.IdnHost.Contains('.') && next.IdnHost.Contains('.') &&
         (current.IdnHost.Equals("www." + next.IdnHost, StringComparison.OrdinalIgnoreCase) || next.IdnHost.Equals("www." + current.IdnHost, StringComparison.OrdinalIgnoreCase));
        return (same || www) && (!www || current.IsDefaultPort && next.IsDefaultPort) && ((current.Scheme == next.Scheme && current.Port == next.Port) || (current.Scheme == "http" && next.Scheme == "https" && current.IsDefaultPort && next.IsDefaultPort));
    }
    static string SafeUrl(Uri u) => u.GetLeftPart(UriPartial.Path) + (u.Query.Length > 0 ? "?[redacted]" : "");
    async Task Analyze()
    {
        if (!Uri.TryCreate(url.Text.Trim(), UriKind.Absolute, out var uri) || !Valid(uri)) { MessageBox.Show("Enter an HTTP or HTTPS URL without credentials."); return; }
        if (MessageBox.Show(this, "Please confirm that you own the target application or have permission to perform this security assessment.\n\nDo you wish to continue?", "Authorization Confirmation", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return; scan.Enabled = false; export.Enabled = false; grid.DataSource = null; findings.Clear(); raw.Clear(); detail.Clear(); status.Text = "Analyzing…"; try
        {
            using var handler = new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false }; using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) }; if (!string.IsNullOrWhiteSpace(agent.Text)) client.DefaultRequestHeaders.UserAgent.ParseAdd(agent.Text); var current = uri; var trace = new StringBuilder(); for (int hop = 0; ; hop++)
            {
                using var response = await client.GetAsync(current, HttpCompletionOption.ResponseHeadersRead); trace.AppendLine($"HTTP/{response.Version} {(int)response.StatusCode} {SafeUrl(current)}"); var location = response.Headers.Location; bool redirect = (int)response.StatusCode is 301 or 302 or 303 or 307 or 308; string stop = ""; string destination = "[unavailable]";
                if (redirect)
                {
                    Uri? next = null;
                    bool resolved = location != null && Uri.TryCreate(current, location, out next) && next != null;
                    if (resolved && Valid(next!)) destination = SafeUrl(next!);
                    trace.AppendLine("Redirect destination: " + destination);
                    if (!follow.Checked) stop = "Redirect following disabled.";
                    else if (!resolved) stop = "Missing or invalid Location.";
                    else if (!AllowedRedirect(current, next!) || !AllowedRedirect(uri, next!)) stop = "Destination outside authorized host/port scope or HTTPS downgrade.";
                    else if (hop >= 5) stop = "Five redirect limit reached.";
                    else { current = next!; continue; }
                    trace.AppendLine(stop);
                }

                var all = response.Headers.Concat(response.Content.Headers).GroupBy(x => x.Key, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.SelectMany(x => x.Value).ToArray(), StringComparer.OrdinalIgnoreCase); string Get(string n) => all.TryGetValue(n, out var v) ? string.Join(", ", v) : ""; string[] Values(string n) => all.TryGetValue(n, out var v) ? v : Array.Empty<string>();
                bool complete = response.IsSuccessStatusCode && !redirect; findings = complete ? Rules.Assess(Get, Values, current.Scheme == "https") : new List<Finding>(); foreach (var h in all) { foreach (var v in h.Value) { var safe = h.Key.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase) ? Rules.RedactCookie(v) : h.Key.Equals("Location", StringComparison.OrdinalIgnoreCase) ? "[redacted; see redirect history]" : h.Key.StartsWith("Content-Security-Policy", StringComparison.OrdinalIgnoreCase) ? Rules.RedactNonce(v) : Rules.SafeHeader(h.Key, v); trace.AppendLine(h.Key + ": " + safe); } }
                raw.Text = trace.ToString(); int configured = findings.Take(6).Count(f => f.Status == "Configured"), applicable = findings.Take(6).Count(f => f.Status != "Not applicable"); context = $"Requested: {SafeUrl(uri)} | Final: {SafeUrl(current)} | HTTP/{response.Version} {(int)response.StatusCode} | {DateTimeOffset.UtcNow:O} | User-Agent: {agent.Text}\r\n" + (complete ? $"Baseline checks configured: {configured}/{applicable} (not a vulnerability score)." : "Assessment incomplete — baseline count withheld. " + stop + " Non-final or unsuccessful response."); grid.DataSource = findings.ToList(); if (grid.Columns.Contains("Value")) grid.Columns["Value"].FillWeight = 150; if (grid.Columns.Contains("Guidance")) grid.Columns["Guidance"].FillWeight = 220; status.Text = context; export.Enabled = true; break;
            }
        }
        catch (Exception ex) { status.Text = "Request failed: " + ex.GetType().Name + ". Check URL, connectivity, User-Agent and TLS certificate."; }
        finally { scan.Enabled = true; }
    }
    void Export() { using var dialog = new SaveFileDialog { Filter = "HTML report|*.html", FileName = "header-assessment.html" }; if (dialog.ShowDialog() != DialogResult.OK) return; string E(string s) => WebUtility.HtmlEncode(s); var b = new StringBuilder("<!doctype html><html lang='en'><meta charset='utf-8'><title>ALTREND Header Auditor 1.2</title><style>body{font:15px system-ui;margin:32px;color:#172b40}h2{margin-top:32px}tr:nth-child(even){background:#f5f8fb}h1{background:#124d82;color:white;padding:20px}table{table-layout:fixed;border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:10px;text-align:left;overflow-wrap:anywhere;vertical-align:top}th{background:#e8eff7}pre{white-space:pre-wrap;overflow-wrap:anywhere} .Configured{color:green}.Missing{color:#a22}.Review{color:#a65b00}</style><h1>ALTREND .NET Header Auditor 1.2.0</h1><pre>"); b.Append(E(context)).Append("</pre><p>Successful final response assessment only. Incomplete scans contain diagnostics but no findings. Missing headers are observations, not confirmed vulnerabilities. Baseline count measures six implemented checks, not overall security. Cookie values and selected sensitive headers are redacted; review before sharing.</p><table><tr><th>Header</th><th>Value</th><th>Status</th><th>Remediation guidance</th></tr>"); foreach (var f in findings) b.Append("<tr><td>").Append(E(f.Header)).Append("</td><td>").Append(E(f.Value)).Append("</td><td class='").Append(E(f.Status)).Append("'>").Append(E(f.Status)).Append("</td><td>").Append(E(f.Guidance)).Append("</td></tr>"); b.Append("</table><h2>Response headers and redirect history</h2><pre>").Append(E(raw.Text)).Append("</pre></html>"); try { File.WriteAllText(dialog.FileName, b.ToString()); MessageBox.Show("Report saved."); } catch (Exception ex) { MessageBox.Show(ex.Message); } }
}
