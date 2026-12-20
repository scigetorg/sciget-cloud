{{- define "d2e.hasManagedSecrets" -}}
{{- $s := .Values.secrets | default dict -}}
{{- if gt (len $s) 0 -}}true{{- else -}}false{{- end -}}
{{- end -}}

{{- define "d2e.secretName" -}}
{{- if .Values.sops -}}
{{- fail "SOPS-encrypted values file was not decrypted by helm-secrets before rendering charts/data2evidence!" -}}
{{- end -}}
{{- $existing := trim (default "" .Values.existingSecret) -}}
{{- $hasManaged := eq (include "d2e.hasManagedSecrets" .) "true" -}}
{{- if and $existing $hasManaged -}}
{{- fail "charts/data2evidence: set EITHER existingSecret OR SOPS-decrypted secrets.*, never both" -}}
{{- end -}}
{{- if and (not $existing) (not $hasManaged) -}}
{{- fail "charts/data2evidence: either existingSecret or SOPS-decrypted secrets.* must be provided" -}}
{{- end -}}
{{- if $existing -}}
{{- $existing -}}
{{- else -}}
data2evidence-secrets
{{- end -}}
{{- end -}}

{{- define "d2e.labels" -}}
app.kubernetes.io/part-of: data2evidence
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "d2e.secretChecksum" -}}
{{- if eq (include "d2e.hasManagedSecrets" .) "true" -}}
{{- toJson (.Values.secrets | default dict) | sha256sum -}}
{{- end -}}
{{- end -}}
