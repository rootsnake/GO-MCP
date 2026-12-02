package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type dockerRequest struct {
	Action string `json:"action"`
	Stack  string `json:"stack,omitempty"`
	Force  bool   `json:"force,omitempty"`
}

type diagRequest struct {
	Target    string `json:"target"`
	Hours     int    `json:"hours,omitempty"`
	MaxEvents int    `json:"max_events,omitempty"`
	UseCached bool   `json:"use_cached,omitempty"`
}

type reportRequest struct {
	Ticket string `json:"ticket,omitempty"`
	Output string `json:"output,omitempty"`
}

type netRequest struct {
	Tool       string `json:"tool"`               // "nmap" ou "tshark"
	Mode       string `json:"mode,omitempty"`       // nmap: "discover"|"scan" | tshark: "interfaces"|"capture"
	Target     string `json:"target,omitempty"`     // nmap scan: IPv4/CIDR/range
	Authorized bool   `json:"authorized,omitempty"` // nmap scan / tshark capture
	Interface  string `json:"interface,omitempty"`  // tshark capture
	Seconds    int    `json:"seconds,omitempty"`    // tshark capture (1..60)
	Filter     string `json:"filter,omitempty"`     // tshark capture filter
}

var diagScripts = map[string]string{
	"support":         "support_diagnostic.ps1",
	"security":        "security_diagnostic.ps1",
	"system_events":   "system_errors.ps1",
	"security_events": "security_events.ps1",
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func runCommandWithTimeout(name string, args []string, workDir string, timeout time.Duration, extraEnv ...string) (string, string, error) {
	cmd := exec.Command(name, args...)
	if workDir != "" {
		cmd.Dir = workDir
	}
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	done := make(chan error, 1)
	go func() { done <- cmd.Run() }()

	select {
	case err := <-done:
		return strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String()), err
	case <-time.After(timeout):
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		return "", "", errors.New("timeout ao executar " + filepath.Base(name))
	}
}

func psQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func runPSFileUTF8(scriptPath string, psTokens []string, workDir string, timeout time.Duration) (string, string, error) {
	escapedPath := psQuote(scriptPath)
	argsJoined := strings.Join(psTokens, " ")
	cmdStr := fmt.Sprintf(
		"[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; $OutputEncoding=[System.Text.Encoding]::UTF8; & %s %s",
		escapedPath,
		argsJoined,
	)
	psArgs := []string{"-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmdStr}
	return runCommandWithTimeout("powershell.exe", psArgs, workDir, timeout)
}

func buildDockerPSTokens(req dockerRequest) ([]string, error) {
	action := strings.ToLower(strings.TrimSpace(req.Action))
	switch action {
	case "list", "status", "up", "down":
	default:
		return nil, fmt.Errorf("ação inválida: %q (use list, status, up ou down)", req.Action)
	}
	tokens := []string{"-Action", psQuote(action)}
	stack := strings.TrimSpace(req.Stack)
	if action != "list" && stack != "" {
		tokens = append(tokens, "-Stack", psQuote(stack))
	}
	if req.Force {
		tokens = append(tokens, "-Force")
	}
	return tokens, nil
}

func handleDocker(scriptPath string, timeout time.Duration) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "use POST /docker"})
			return
		}
		defer r.Body.Close()
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)

		var req dockerRequest
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "JSON inválido: " + err.Error()})
			return
		}

		psTokens, err := buildDockerPSTokens(req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}

		out, errText, err := runPSFileUTF8(scriptPath, psTokens, "", timeout)
		cleanOut := strings.TrimPrefix(out, "\uFEFF")
		if json.Valid([]byte(cleanOut)) {
			status := http.StatusOK
			if err != nil {
				status = http.StatusInternalServerError
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(cleanOut))
			return
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error(), "stderr": errText, "stdout": cleanOut})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "stdout": cleanOut, "stderr": errText})
	}
}

func handleDiag(baseDir, diagDir string, timeout time.Duration) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "use POST /diag"})
			return
		}
		defer r.Body.Close()
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)

		var req diagRequest
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "JSON inválido: " + err.Error()})
			return
		}

		target := strings.TrimSpace(req.Target)
		scriptName, ok := diagScripts[target]
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "target inválido"})
			return
		}

		_ = os.MkdirAll(diagDir, 0o755)
		jsonOutPath := filepath.Join(diagDir, target+".json")

		if req.UseCached {
			raw, err := os.ReadFile(jsonOutPath)
			if err != nil {
				writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "JSON cache não encontrado: " + err.Error()})
				return
			}
			clean := strings.TrimPrefix(string(raw), "\uFEFF")
			var parsed any
			if json.Valid([]byte(clean)) {
				_ = json.Unmarshal([]byte(clean), &parsed)
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "target": target, "cached": true, "data": parsed})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "target": target, "cached": true, "raw": clean})
			return
		}

		scriptPath := filepath.Join(baseDir, scriptName)
		var psTokens []string
		if target == "security_events" {
			hours := req.Hours
			if hours <= 0 {
				hours = 24
			}
			maxEvents := req.MaxEvents
			if maxEvents <= 0 {
				maxEvents = 100
			}
			psTokens = append(psTokens,
				"-Hours", fmt.Sprintf("%d", hours),
				"-MaxEvents", fmt.Sprintf("%d", maxEvents),
				"-OutputPath", psQuote(jsonOutPath),
			)
		}

		out, errText, err := runPSFileUTF8(scriptPath, psTokens, baseDir, timeout)
		cleanOut := strings.TrimPrefix(out, "\uFEFF")

		if target != "security_events" && cleanOut != "" {
			_ = os.WriteFile(jsonOutPath, []byte(cleanOut), 0o644)
		}

		if target == "security_events" && err == nil {
			if rawSaved, readErr := os.ReadFile(jsonOutPath); readErr == nil {
				cleanOut = strings.TrimPrefix(string(rawSaved), "\uFEFF")
			}
		}

		if json.Valid([]byte(cleanOut)) {
			var parsed any
			_ = json.Unmarshal([]byte(cleanOut), &parsed)
			status := http.StatusOK
			if err != nil {
				status = http.StatusInternalServerError
			}
			writeJSON(w, status, map[string]any{"ok": err == nil, "target": target, "file": jsonOutPath, "data": parsed, "stderr": errText})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error(), "stderr": errText, "stdout": cleanOut})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "target": target, "file": jsonOutPath, "stdout": cleanOut, "stderr": errText})
	}
}

func handleReport(pythonBin, baseDir, diagDir string, timeout time.Duration) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "use POST /report"})
			return
		}
		defer r.Body.Close()
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)

		var req reportRequest
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "JSON inválido: " + err.Error()})
			return
		}

		ticket := strings.TrimSpace(req.Ticket)
		if ticket == "" {
			ticket = "LOCAL-TEST"
		}
		outMD := strings.TrimSpace(req.Output)
		if outMD == "" {
			outMD = filepath.Join(diagDir, "endpoint_triage_report.md")
		}

		scriptPath := filepath.Join(baseDir, "report_generator.py")
		args := []string{
			scriptPath,
			"--support", filepath.Join(diagDir, "support.json"),
			"--security", filepath.Join(diagDir, "security.json"),
			"--system-events", filepath.Join(diagDir, "system_events.json"),
			"--security-events", filepath.Join(diagDir, "security_events.json"),
			"--ticket", ticket,
			"--output", outMD,
		}

		out, errText, err := runCommandWithTimeout(pythonBin, args, baseDir, timeout, "PYTHONUTF8=1", "PYTHONIOENCODING=utf-8")
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error(), "stderr": errText, "stdout": out})
			return
		}

		mdBytes, readErr := os.ReadFile(outMD)
		mdText := ""
		if readErr == nil {
			mdText = string(mdBytes)
		}

		var pyResult any
		if json.Valid([]byte(out)) {
			_ = json.Unmarshal([]byte(out), &pyResult)
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"ok":       true,
			"result":   pyResult,
			"report":   outMD,
			"markdown": mdText,
			"stderr":   errText,
		})
	}
}

func handleNet(pythonBin, baseDir, diagDir string, timeout time.Duration) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "use POST /net"})
			return
		}
		defer r.Body.Close()
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)

		var req netRequest
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "JSON inválido: " + err.Error()})
			return
		}

		tool := strings.ToLower(strings.TrimSpace(req.Tool))
		mode := strings.ToLower(strings.TrimSpace(req.Mode))

		var scriptName string
		var args []string

		switch tool {
		case "nmap":
			scriptName = "nmap_scan.py"
			if mode == "" {
				mode = "discover"
			}
			switch mode {
			case "discover":
				args = []string{filepath.Join(baseDir, scriptName), "discover"}
			case "scan":
				if !req.Authorized {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "scan exige authorized=true"})
					return
				}
				target := strings.TrimSpace(req.Target)
				if target == "" {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "scan exige target explícito"})
					return
				}
				args = []string{filepath.Join(baseDir, scriptName), "scan", "--target", target, "--confirm-authorized"}
			default:
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "mode inválido para nmap (use discover ou scan)"})
				return
			}

		case "tshark":
			scriptName = "tshark_analyze.py"
			if mode == "" {
				mode = "interfaces"
			}
			switch mode {
			case "interfaces":
				args = []string{filepath.Join(baseDir, scriptName), "interfaces"}
			case "capture":
				if !req.Authorized {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "capture exige authorized=true"})
					return
				}
				iface := strings.TrimSpace(req.Interface)
				if iface == "" {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "capture exige interface"})
					return
				}
				secs := req.Seconds
				if secs <= 0 {
					secs = 15
				}
				if secs > 60 {
					secs = 60
				}
				args = []string{filepath.Join(baseDir, scriptName), "capture", "--interface", iface, "--duration", fmt.Sprintf("%d", secs), "--confirm-authorized"}
				if f := strings.TrimSpace(req.Filter); f != "" {
					args = append(args, "--capture-filter", f)
				}
			default:
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "mode inválido para tshark (use interfaces ou capture)"})
				return
			}

		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "tool inválido (use nmap ou tshark)"})
			return
		}

		out, errText, err := runCommandWithTimeout(pythonBin, args, baseDir, timeout, "PYTHONUTF8=1", "PYTHONIOENCODING=utf-8")
		cleanOut := strings.TrimPrefix(out, "\uFEFF")

		_ = os.MkdirAll(diagDir, 0o755)
		savedFile := filepath.Join(diagDir, fmt.Sprintf("%s_%s.json", tool, mode))
		if cleanOut != "" && json.Valid([]byte(cleanOut)) {
			_ = os.WriteFile(savedFile, []byte(cleanOut), 0o644)
		}

		if json.Valid([]byte(cleanOut)) {
			var parsed any
			_ = json.Unmarshal([]byte(cleanOut), &parsed)
			status := http.StatusOK
			if err != nil {
				status = http.StatusInternalServerError
			}
			writeJSON(w, status, map[string]any{
				"ok":     err == nil,
				"tool":   tool,
				"mode":   mode,
				"file":   savedFile,
				"data":   parsed,
				"stderr": errText,
			})
			return
		}

		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error(), "stderr": errText, "stdout": cleanOut})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "tool": tool, "mode": mode, "file": savedFile, "stdout": cleanOut, "stderr": errText})
	}
}

const dashboardHTML = `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Stack Control</title><style>
body{margin:0;background:#0b1018;color:#e8edf5;font:15px system-ui,Segoe UI,sans-serif}main{max-width:1100px;margin:40px auto;padding:0 22px}header{display:flex;justify-content:space-between;align-items:center}h1{font-size:32px;margin-bottom:5px}p,.muted{color:#94a3b8}.button{border:1px solid #35465a;background:#172333;color:#eaf0f7;padding:10px 13px;border-radius:9px;cursor:pointer}.primary{background:#55d6a2;color:#07160f;border:0}.danger{color:#ffaaa3}.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:14px;margin-top:22px}.card{background:#121d2a;border:1px solid #26364a;border-radius:14px;padding:17px;margin-top:16px}.card h2{margin:0 0 7px}.path{font-size:11px;color:#8292a6;overflow-wrap:anywhere}.chips{display:flex;gap:6px;flex-wrap:wrap;margin:14px 0}.chip{background:#1a2939;padding:5px 8px;border-radius:6px;font-size:11px;color:#b7c6d8}.actions{display:flex;gap:7px;flex-wrap:wrap}.empty{padding:28px;border:1px dashed #344357;border-radius:12px;color:#aab8c8}.status{padding:7px 10px;border-radius:99px;background:#152a20;color:#78e2b2;font-size:12px}.warn{margin-top:20px;font-size:12px;color:#d5ad6a}pre{white-space:pre-wrap;overflow:auto;max-height:420px;background:#080e16;padding:12px;border-radius:8px}.summary-box{margin-top:10px;padding:10px 12px;background:#0d1622;border:1px solid #233347;border-radius:8px;font-size:13px}.input-net{padding:9px 11px;border-radius:8px;border:1px solid #35465a;background:#0d1622;color:#e8edf5;min-width:230px}</style></head><body><main><header><div><div class="muted">INFRA · OPERAÇÕES LOCAIS</div><h1>Stack Control</h1><p>Inventário, operações Docker e diagnóstico local</p></div><div><span id="conn" class="status">A verificar</span> <button class="button" id="refresh">Atualizar</button></div></header><p id="summary" class="muted"></p><section id="cards" class="grid"><div class="empty">A carregar…</div></section>

<section class="card">
  <h2>Diagnóstico &amp; Relatório (Windows / Python)</h2>
  <p class="muted">Executa os scripts locais ou lê o cache em test-output e gera o relatório Markdown.</p>
  <div class="actions" id="diag-actions">
    <button class="button" data-diag="support">Support</button>
    <button class="button" data-diag="security">Security</button>
    <button class="button" data-diag="system_events">System Events</button>
    <button class="button" data-diag="security_events">Security Events (24h)</button>
    <button class="button primary" id="gen-report">Gerar Relatório (.md)</button>
  </div>
  <p id="diag-status" class="muted" style="margin-top:10px">Pronto para executar.</p>
  <div id="diag-summary" class="summary-box" style="display:none"></div>
  <pre id="diag-out">Sem saída ainda.</pre>
</section>

<section class="card">
  <h2>Validação Local de Rede (Nmap / TShark)</h2>
  <p class="muted">Testa nmap_scan.py e tshark_analyze.py na pasta local e salva o JSON em test-output.</p>
  <div class="actions" id="net-actions" style="margin-bottom:10px">
    <button class="button" data-net="nmap_discover">Nmap: Rotas (discover)</button>
    <button class="button" data-net="tshark_ifaces">TShark: Interfaces</button>
  </div>
  <div class="actions" style="align-items:center">
    <input id="scan-target" class="input-net" placeholder="Alvo IPv4/CIDR (ex: 192.168.200.0/24)" value="192.168.200.0/24">
    <label class="muted" style="font-size:13px;display:flex;align-items:center;gap:6px">
      <input type="checkbox" id="scan-auth"> Autorizado
    </label>
    <button class="button primary" id="run-nmap-scan">Nmap: Scan Hosts</button>
  </div>
  <p id="net-status" class="muted" style="margin-top:10px">Pronto para validar.</p>
  <div id="net-hosts" class="summary-box" style="display:none"></div>
  <pre id="net-out">Sem saída ainda.</pre>
</section>

<p class="warn">Painel sem autenticação nesta fase. Mantém o bridge apenas em 127.0.0.1; não o exponhas à rede/Internet. Desligar usa docker compose down.</p><dialog id="dlg"><h3 id="dlgtitle">Confirmar</h3><p id="dlgtext"></p><label>Escreve o nome da stack para confirmar:</label><p><input id="dlginput"></p><button class="button" id="cancel">Cancelar</button> <button class="button primary" id="go">Executar</button></dialog><dialog id="result"><h3>Resultado</h3><pre id="out"></pre><button class="button" id="close">Fechar</button></dialog>
<script>
const $=s=>document.querySelector(s);let stacks=[],pending=null;
const EVENT_INFO={
  '10016':'Permissão DCOM (DistributedCOM): aviso comum de ativação local COM; geralmente benigno no Windows.',
  '4096':'VBScript Deprecation Alert: alerta informativo sobre uso/descontinuação de VBScript.',
  '4625':'Falha de Logon: tentativa de autenticação rejeitada; picos pedem investigação.',
  '4672':'Privilégios Especiais (Admin Logon): sessão iniciada com privilégios elevados.',
  '4688':'Criação de Processo: registro de execução de processo no host.',
  '5007':'Configuração do Defender alterada: validar se foi atualização/política legítima.',
  '1116':'Detecção de Ameaça (Defender): item detectado pelo antivírus.',
  '1117':'Ação do Defender: mitigação/quarentena aplicada sobre detecção.',
  '7031':'Serviço Encerrado Inesperadamente: falha de serviço com ação de recuperação.',
  '7034':'Serviço Encerrou sem Aviso: encerramento abrupto de serviço.'
};
function esc(x){return String(x==null?'':x).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function renderEventSummary(data){
  const box=$('#diag-summary');
  if(!data||!Array.isArray(data.Events)||!data.Events.length){box.style.display='none';box.innerHTML='';return}
  const counts={};
  data.Events.forEach(ev=>{const k=String(ev.EventID||'Unknown');counts[k]=(counts[k]||0)+1});
  const rows=Object.entries(counts).sort((a,b)=>b[1]-a[1]).map(([id,qtd])=>{
    const info=EVENT_INFO[id]||'Evento sem descrição no catálogo local.';
    return '<li><strong>EventID '+esc(id)+'</strong>: <strong>'+qtd+'x</strong> — '+esc(info)+'</li>';
  }).join('');
  box.innerHTML='<div><strong>Resumo por EventID ('+data.Events.length+' eventos):</strong></div><ul style="margin:6px 0 0;padding-left:18px">'+rows+'</ul>';
  box.style.display='block';
}
function renderHosts(data){
  const box=$('#net-hosts');
  if(!data||!Array.isArray(data.hosts)||!data.hosts.length){box.style.display='none';box.innerHTML='';return}
  const items=data.hosts.map(h=>{
    const macObj=(h.addresses||[]).find(a=>a.addrtype==='mac');
    const macTxt=macObj?(macObj.addr+(macObj.vendor?' · '+macObj.vendor:'')):'local / sem MAC';
    return '<li><strong>'+esc(h.ipv4||'sem-ip')+'</strong> ['+esc(h.status||'')+' / '+esc(h.reason||'')+'] — '+esc(macTxt)+'</li>';
  }).join('');
  const upCount=(data.summary&&data.summary.up!=null)?data.summary.up:data.hosts.length;
  box.innerHTML='<div><strong>Hosts ativos ('+upCount+'):</strong></div><ul style="margin:6px 0 0;padding-left:18px">'+items+'</ul>';
  box.style.display='block';
}
async function api(action,stack){const r=await fetch('/docker',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:action,stack:stack||''})});let d=await r.json();if(!r.ok||d.ok===false)throw Error([d.error,d.reason,d.stderr,d.stdout].filter(Boolean).join('\n')||('HTTP '+r.status));return d}
function render(){const root=$('#cards');$('#summary').textContent=stacks.length+' stack(s) · '+stacks.reduce((n,s)=>n+(Number(s.running_containers)||0),0)+' container(s) ativos';if(!stacks.length){root.innerHTML='<div class="empty">Não foram encontradas stacks Compose. Confirma as raízes pesquisadas pelo script.</div>';return}root.innerHTML=stacks.map((s,i)=>{let services=(s.services||[]).map(x=>'<span class="chip">'+esc(x)+'</span>').join('');let ports=(s.declared_ports||[]).map(x=>'<span class="chip">porta '+esc(x)+'</span>').join('');let run=Number(s.running_containers)||0;return '<article class="card"><h2>'+esc(s.stack)+'</h2><div class="status">'+run+' / '+(Number(s.total_containers)||0)+' containers ativos</div><p class="path">'+esc(s.compose_file||s.stack_dir)+'</p><div class="chips">'+services+ports+'</div><div class="actions"><button class="button" data-a="status" data-i="'+i+'">Estado</button><button class="button primary" data-a="up" data-i="'+i+'">Ligar</button><button class="button danger" data-a="down" data-i="'+i+'">Desligar</button></div></article>'}).join('')}
async function refresh(){ $('#cards').innerHTML='<div class="empty">A atualizar inventário…</div>';try{let d=await api('list');stacks=d.stacks||[];render();$('#conn').textContent='Bridge ligado'}catch(e){$('#cards').innerHTML='<div class="empty">Erro: '+esc(e.message)+'. Confirma que docker-bridge.exe está em execução.</div>';$('#conn').textContent='Sem ligação'} }

$('#diag-actions').onclick=async e=>{
  let btn=e.target.closest('button[data-diag]');
  if(!btn)return;
  let target=btn.dataset.diag;
  $('#diag-status').textContent='Executando '+target+'…';
  $('#diag-summary').style.display='none';
  try{
    let r=await fetch('/diag',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target:target,hours:24,max_events:100})});
    let d=await r.json();
    if(!r.ok||d.ok===false)throw Error(d.error||d.stderr||('HTTP '+r.status));
    let total=(d.data&&Array.isArray(d.data.Events))?(' · TotalEvents: '+d.data.Events.length):'';
    let host=(d.data&&d.data.Hostname)?(' · Host: '+d.data.Hostname):'';
    $('#diag-status').textContent='OK: '+target+host+total;
    renderEventSummary(d.data);
    $('#diag-out').textContent=JSON.stringify(d.data||d,null,2);
  }catch(err){
    $('#diag-status').textContent='Falha em '+target;
    $('#diag-out').textContent=err.message;
  }
};

$('#gen-report').onclick=async()=>{
  $('#diag-status').textContent='Gerando relatório via report_generator.py…';
  $('#diag-summary').style.display='none';
  try{
    let r=await fetch('/report',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ticket:'AUTO-TEST'})});
    let d=await r.json();
    if(!r.ok||d.ok===false)throw Error(d.error||d.stderr||('HTTP '+r.status));
    $('#diag-status').textContent='Relatório gerado: '+(d.report||'endpoint_triage_report.md');
    $('#diag-out').textContent=d.markdown||JSON.stringify(d,null,2);
  }catch(err){
    $('#diag-status').textContent='Falha ao gerar relatório';
    $('#diag-out').textContent=err.message;
  }
};

$('#net-actions').onclick=async e=>{
  let btn=e.target.closest('button[data-net]');
  if(!btn)return;
  let action=btn.dataset.net;
  let payload=(action==='tshark_ifaces')?{tool:'tshark',mode:'interfaces'}:{tool:'nmap',mode:'discover'};
  $('#net-status').textContent='Executando '+action+'…';
  $('#net-hosts').style.display='none';
  try{
    let r=await fetch('/net',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
    let d=await r.json();
    if(!r.ok||d.ok===false)throw Error([d.error,d.stderr,d.stdout].filter(Boolean).join('\n')||('HTTP '+r.status));
    $('#net-status').textContent='OK: '+payload.tool+' ('+payload.mode+') -> '+(d.file||'');
    renderHosts(d.data);
    $('#net-out').textContent=JSON.stringify(d.data||d,null,2);
  }catch(err){
    $('#net-status').textContent='Falha em '+action;
    $('#net-out').textContent=err.message;
  }
};

$('#run-nmap-scan').onclick=async()=>{
  const target=$('#scan-target').value.trim();
  const authorized=$('#scan-auth').checked;
  if(!target){alert('Informe o alvo (ex: 192.168.200.0/24).');return}
  if(!authorized){alert('Marque "Autorizado" para executar o scan.');return}
  $('#net-status').textContent='Executando nmap scan em '+target+'…';
  $('#net-hosts').style.display='none';
  try{
    const r=await fetch('/net',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({tool:'nmap',mode:'scan',target:target,authorized:true})});
    const d=await r.json();
    if(!r.ok||d.ok===false)throw Error([d.error,d.stderr,d.stdout].filter(Boolean).join('\n')||('HTTP '+r.status));
    $('#net-status').textContent='OK: nmap (scan) -> '+(d.file||'');
    renderHosts(d.data);
    $('#net-out').textContent=JSON.stringify(d.data||d,null,2);
  }catch(err){
    $('#net-status').textContent='Falha em nmap_scan';
    $('#net-out').textContent=err.message;
  }
};

$('#refresh').onclick=refresh;$('#cards').onclick=async e=>{let b=e.target.closest('button[data-a]');if(!b)return;let s=stacks[Number(b.dataset.i)],a=b.dataset.a;if(a==='status'){try{let d=await api(a,s.stack);$('#out').textContent=JSON.stringify(d,null,2);$('#result').showModal();await refresh()}catch(x){alert(x.message)}return}pending={action:a,stack:s.stack};$('#dlgtitle').textContent=a==='up'?'Ligar stack?':'Desligar stack?';$('#dlgtext').textContent=(a==='up'?'Será executado docker compose up -d para ':'Será executado docker compose down para ')+s.stack+'.';$('#dlginput').value='';$('#go').disabled=true;$('#dlg').showModal()};$('#dlginput').oninput=()=>{$('#go').disabled=$('#dlginput').value.trim().toLowerCase()!==pending.stack.toLowerCase()};$('#cancel').onclick=()=>$('#dlg').close();$('#go').onclick=async()=>{let p=pending;$('#go').disabled=true;$('#go').textContent='A executar…';try{let d=await api(p.action,p.stack);$('#dlg').close();$('#out').textContent=JSON.stringify(d,null,2);$('#result').showModal();await refresh()}catch(e){$('#dlg').close();alert('Falhou: '+e.message)}finally{pending=null;$('#go').textContent='Executar'}};$('#close').onclick=()=>$('#result').close();refresh();
</script></main></body></html>`

func handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'")
	_, _ = w.Write([]byte(dashboardHTML))
}

func main() {
	addr := envOrDefault("LISTEN_ADDR", "127.0.0.1:8787")
	scriptPath := envOrDefault("SCRIPT_PATH", `C:\GO-MCP\scripts\automation\ListenDocker.ps1`)
	baseDir := envOrDefault("BASE_DIR", `C:\AUTOM`)
	diagDir := envOrDefault("DIAG_DIR", `C:\AUTOM\test-output`)
	pythonBin := envOrDefault("PYTHON_BIN", "python")

	mux := http.NewServeMux()
	mux.HandleFunc("/", handleDashboard)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "addr": addr})
	})
	mux.HandleFunc("/docker", handleDocker(scriptPath, 120*time.Second))
	mux.HandleFunc("/diag", handleDiag(baseDir, diagDir, 120*time.Second))
	mux.HandleFunc("/report", handleReport(pythonBin, baseDir, diagDir, 120*time.Second))
	mux.HandleFunc("/net", handleNet(pythonBin, baseDir, diagDir, 120*time.Second))

	server := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      130 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	log.Printf("Bridge e painel em http://%s/ (docker: %s | base: %s | diag: %s)", addr, scriptPath, baseDir, diagDir)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}