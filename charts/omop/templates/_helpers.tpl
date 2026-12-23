{{- define "omop.hasManagedSecrets" -}}
{{- $s := .Values.secrets | default dict -}}
{{- if gt (len $s) 0 -}}true{{- else -}}false{{- end -}}
{{- end -}}

{{- define "omop.secretName" -}}
{{- if .Values.sops -}}
{{- fail "SOPS-encrypted values file was not decrypted by helm-secrets before rendering charts/omop!" -}}
{{- end -}}
{{- $existing := trim (default "" .Values.existingSecret) -}}
{{- $hasManaged := eq (include "omop.hasManagedSecrets" .) "true" -}}
{{- if and $existing $hasManaged -}}
{{- fail "charts/omop: set EITHER existingSecret OR SOPS-decrypted secrets.*, never both" -}}
{{- end -}}
{{- if and (not $existing) (not $hasManaged) -}}
{{- fail "charts/omop: either existingSecret or SOPS-decrypted secrets.* must be provided (see docs/omop-vre.md)" -}}
{{- end -}}
{{- if $existing -}}
{{- $existing -}}
{{- else -}}
omop-secrets
{{- end -}}
{{- end -}}

{{- define "omop.labels" -}}
app.kubernetes.io/part-of: omop
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "omop.anyIngress" -}}
{{- $atlasPublic := and ((.Values.atlas).enabled) ((.Values.ingress).enabled) -}}
{{- $aresPublic := and ((.Values.ares).enabled) (((.Values.ares).ingress).enabled) -}}
{{- $shinyPublic := and ((.Values.shiny).enabled) (((.Values.shiny).ingress).enabled) -}}
{{- if or $atlasPublic $aresPublic $shinyPublic -}}true{{- else -}}false{{- end -}}
{{- end -}}

{{- define "omop.oidcActive" -}}
{{- $jh := .Values.jupyterhubAuth | default dict -}}
{{- if and (eq (include "omop.anyIngress" .) "true") $jh.enabled -}}true{{- else -}}false{{- end -}}
{{- end -}}

{{- define "omop.aresForwardAuthActive" -}}
{{- $jh := .Values.jupyterhubAuth | default dict -}}
{{- $ares := .Values.ares | default dict -}}
{{- $aresIng := $ares.ingress | default dict -}}
{{- if and $ares.enabled $aresIng.enabled $jh.enabled (not (default false $ares.allowPublicReadOnly)) -}}true{{- else -}}false{{- end -}}
{{- end -}}

{{- define "omop.shinyForwardAuthActive" -}}
{{- $jh := .Values.jupyterhubAuth | default dict -}}
{{- $shiny := .Values.shiny | default dict -}}
{{- $shinyIng := $shiny.ingress | default dict -}}
{{- if and $shiny.enabled $shinyIng.enabled $jh.enabled -}}true{{- else -}}false{{- end -}}
{{- end -}}

{{- define "omop.forwardAuthActive" -}}
{{- if or (eq (include "omop.aresForwardAuthActive" .) "true") (eq (include "omop.shinyForwardAuthActive" .) "true") -}}true{{- else -}}false{{- end -}}
{{- end -}}

{{- define "omop.validateAdminLogins" -}}
{{- $auth := .Values.auth | default dict -}}
{{- $logins := $auth.adminLogins | default list -}}
{{- range $login := $logins -}}
{{- $norm := lower (trim $login) -}}
{{- $valid := regexMatch "^(aaf:[^@\\s]+@[^@\\s]+\\.[^@\\s]+|github:[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?)$" $norm -}}
{{- if or (not $valid) (and (hasPrefix "github:" $norm) (contains "--" $norm)) -}}
{{- fail (printf "charts/omop: auth.adminLogins entry %q must be a namespaced principal ('aaf:<email>' or 'github:<username>')" $login) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "omop.validateDigestPinnedImage" -}}
{{- $label := index . 0 -}}
{{- $image := trim (toString (index . 1)) -}}
{{- if not (regexMatch "^[^\\s]+@sha256:[a-f0-9]{64}$" $image) -}}
{{- fail (printf "charts/omop: %s must be pinned by full immutable @sha256:<64-hex> digest (got %q)" $label $image) -}}
{{- end -}}
{{- end -}}

{{- define "omop.secretChecksum" -}}
{{- if eq (include "omop.hasManagedSecrets" .) "true" -}}
{{- toJson (.Values.secrets | default dict) | sha256sum -}}
{{- end -}}
{{- end -}}
