package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

type dockerRequest struct {
	Action string `json:"action"`
	Stack  string `json:"stack,omitempty"`
	Force  bool   `json:"force,omitempty"`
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

func buildPSArgs(scriptPath string, req dockerRequest) ([]string, error) {
	action := strings.ToLower(strings.TrimSpace(req.Action))
	switch action {
	case "list", "status", "up", "down":
	default:
		return nil, fmt.Errorf("acao invalida: %q (use list, status, up ou down)", req.Action)
	}

	args := []string{
		"-NoProfile",
		"-ExecutionPolicy", "Bypass",
		"-File", scriptPath,
		"-Action", action,
	}

	stack := strings.TrimSpace(req.Stack)
	if action != "list" && stack != "" {
		args = append(args, "-Stack", stack)
	}

	if req.Force {
		args = append(args, "-Force")
	}

	return args, nil
}

func handleDocker(scriptPath string, timeout time.Duration) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{
				"ok":    false,
				"error": "use POST /docker",
			})
			return
		}

		defer r.Body.Close()
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)

		var req dockerRequest
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"ok":    false,
				"error": "JSON invalido: " + err.Error(),
			})
			return
		}

		psArgs, err := buildPSArgs(scriptPath, req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"ok":    false,
				"error": err.Error(),
			})
			return
		}

		cmd := exec.Command("powershell.exe", psArgs...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr

		done := make(chan error, 1)
		go func() {
			done <- cmd.Run()
		}()

		select {
		case err := <-done:
			outTrimmed := strings.TrimSpace(stdout.String())
			errTrimmed := strings.TrimSpace(stderr.String())

			if json.Valid([]byte(outTrimmed)) {
				status := http.StatusOK
				if err != nil {
					status = http.StatusInternalServerError
				}
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(status)
				_, _ = w.Write([]byte(outTrimmed))
				return
			}

			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{
					"ok":     false,
					"error":  err.Error(),
					"stderr": errTrimmed,
					"stdout": outTrimmed,
				})
				return
			}

			writeJSON(w, http.StatusOK, map[string]any{
				"ok":     true,
				"stdout": outTrimmed,
				"stderr": errTrimmed,
			})

		case <-time.After(timeout):
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			writeJSON(w, http.StatusGatewayTimeout, map[string]any{
				"ok":    false,
				"error": "timeout ao executar ListenDocker.ps1",
			})
		}
	}
}

// Sem crases dentro desta raw string: o JavaScript usa concatenação normal.
const dashboardHTML = `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Stack Control</title><style>
body{margin:0;background:#0b1018;color:#e8edf5;font:15px system-ui,Segoe UI,sans-serif}main{max-width:1100px;margin:40px auto;padding:0 22px}header{display:flex;justify-content:space-between;align-items:center}h1{font-size:32px;margin-bottom:5px}p,.muted{color:#94a3b8}.button{border:1px solid #35465a;background:#172333;color:#eaf0f7;padding:10px 13px;border-radius:9px;cursor:pointer}.primary{background:#55d6a2;color:#07160f;border:0}.danger{color:#ffaaa3}.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:14px;margin-top:22px}.card{background:#121d2a;border:1px solid #26364a;border-radius:14px;padding:17px}.card h2{margin:0 0 7px}.path{font-size:11px;color:#8292a6;overflow-wrap:anywhere}.chips{display:flex;gap:6px;flex-wrap:wrap;margin:14px 0}.chip{background:#1a2939;padding:5px 8px;border-radius:6px;font-size:11px;color:#b7c6d8}.actions{display:flex;gap:7px}.empty{padding:28px;border:1px dashed #344357;border-radius:12px;color:#aab8c8}.status{padding:7px 10px;border-radius:99px;background:#152a20;color:#78e2b2;font-size:12px}.warn{margin-top:20px;font-size:12px;color:#d5ad6a}pre{white-space:pre-wrap;overflow:auto;background:#080e16;padding:12px;border-radius:8px}</style></head><body><main><header><div><div class="muted">INFRA · OPERAÇÕES LOCAIS</div><h1>Stack Control</h1><p>Inventário e operações via Docker Bridge</p></div><div><span id="conn" class="status">A verificar</span> <button class="button" id="refresh">Atualizar</button></div></header><p id="summary" class="muted"></p><section id="cards" class="grid"><div class="empty">A carregar…</div></section><p class="warn">Painel sem autenticação nesta fase. Mantém o bridge apenas em 127.0.0.1; não o exponhas à rede/Internet. Desligar usa docker compose down.</p><dialog id="dlg"><h3 id="dlgtitle">Confirmar</h3><p id="dlgtext"></p><label>Escreve o nome da stack para confirmar:</label><p><input id="dlginput"></p><button class="button" id="cancel">Cancelar</button> <button class="button primary" id="go">Executar</button></dialog><dialog id="result"><h3>Resultado</h3><pre id="out"></pre><button class="button" id="close">Fechar</button></dialog>
<script>
const $=s=>document.querySelector(s);let stacks=[],pending=null;
function esc(x){return String(x==null?'':x).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function api(action,stack){const r=await fetch('/docker',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:action,stack:stack||''})});let d=await r.json();if(!r.ok||d.ok===false)throw Error([d.error,d.reason,d.stderr,d.stdout].filter(Boolean).join('\n')||('HTTP '+r.status));return d}
function render(){const root=$('#cards');$('#summary').textContent=stacks.length+' stack(s) · '+stacks.reduce((n,s)=>n+(Number(s.running_containers)||0),0)+' container(s) ativos';if(!stacks.length){root.innerHTML='<div class="empty">Não foram encontradas stacks Compose. Confirma as raízes pesquisadas pelo script.</div>';return}root.innerHTML=stacks.map((s,i)=>{let services=(s.services||[]).map(x=>'<span class="chip">'+esc(x)+'</span>').join('');let ports=(s.declared_ports||[]).map(x=>'<span class="chip">porta '+esc(x)+'</span>').join('');let run=Number(s.running_containers)||0;return '<article class="card"><h2>'+esc(s.stack)+'</h2><div class="status">'+run+' / '+(Number(s.total_containers)||0)+' containers ativos</div><p class="path">'+esc(s.compose_file||s.stack_dir)+'</p><div class="chips">'+services+ports+'</div><div class="actions"><button class="button" data-a="status" data-i="'+i+'">Estado</button><button class="button primary" data-a="up" data-i="'+i+'">Ligar</button><button class="button danger" data-a="down" data-i="'+i+'">Desligar</button></div></article>'}).join('')}
async function refresh(){ $('#cards').innerHTML='<div class="empty">A atualizar inventário…</div>';try{let d=await api('list');stacks=d.stacks||[];render();$('#conn').textContent='Bridge ligado'}catch(e){$('#cards').innerHTML='<div class="empty">Erro: '+esc(e.message)+'. Confirma que docker-bridge.exe está em execução.</div>';$('#conn').textContent='Sem ligação'} }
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
	timeoutSec := 120 * time.Second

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
	mux.HandleFunc("/docker", handleDocker(scriptPath, timeoutSec))

	server := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      130 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	log.Printf("Bridge e painel em http://%s/ (script: %s)", addr, scriptPath)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
