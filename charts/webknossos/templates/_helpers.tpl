{{- define "webknossos.secretName" -}}
{{- required "webknossos.existingSecret must be set to a pre-existing Kubernetes Secret name (see docs/webknossos.md)" .Values.existingSecret -}}
{{- end -}}

{{- define "webknossos.labels" -}}
app.kubernetes.io/part-of: webknossos
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "webknossos.rootLandingEnabled" -}}
{{- $auth := .Values.jupyterhubAuth | default dict -}}
{{- $root := $auth.rootLanding | default dict -}}
{{- $enabled := false -}}
{{- if hasKey $root "enabled" -}}
  {{- if not (kindIs "bool" $root.enabled) -}}
    {{- fail "charts/webknossos: jupyterhubAuth.rootLanding.enabled must be a boolean" -}}
  {{- end -}}
  {{- $enabled = $root.enabled -}}
{{- end -}}
{{- if and .Values.ingress.enabled $auth.enabled $enabled -}}
true
{{- else -}}
false
{{- end -}}
{{- end -}}
