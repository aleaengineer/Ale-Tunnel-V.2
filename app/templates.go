package app

import (
	"net/http"
	"os"
	"path/filepath"

	"github.com/nikolalohinski/gonja/v2"
	"github.com/nikolalohinski/gonja/v2/exec"
)

func init() {
	gonja.DefaultEnvironment.Filters.Register("idr", func(e *exec.Evaluator, in *exec.Value, params *exec.VarArgs) *exec.Value {
		n := in.Integer()
		return exec.AsValue(formatIDR(n))
	})
	gonja.DefaultEnvironment.Filters.Register("trxdate", func(e *exec.Evaluator, in *exec.Value, params *exec.VarArgs) *exec.Value {
		return exec.AsValue(depositDateCode(in.String()))
	})
}

func renderTemplate(w http.ResponseWriter, name string, ctx map[string]any) {
	root, _ := os.Getwd()
	tpl, err := gonja.FromFile(filepath.Join(root, "app", "templates", name))
	if err != nil { http.Error(w, "template error: "+err.Error(), 500); return }
	gc := exec.NewContext(ctx)
	out, err := tpl.ExecuteToString(gc)
	if err != nil { http.Error(w, "render error: "+err.Error(), 500); return }
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(out))
}
