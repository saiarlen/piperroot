package sourcecode

import (
	"path"
	"strings"
)

func File(p string) bool {
	switch path.Ext(p) {
	case ".go", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".php", ".phtml", ".java", ".jsp", ".cs", ".aspx", ".sh", ".ps1", ".pl", ".rb", ".vb", ".lua", ".bash", ".gradle", ".csproj", ".vue", ".lock":
		return true
	}
	switch path.Base(p) {
	case "package.json", "go.mod", "go.sum", "requirements.txt", "composer.json", "dockerfile", ".env", "pom.xml":
		return true
	}
	return strings.Contains(p, "node_modules/") && !strings.Contains(p, ".log")
}
