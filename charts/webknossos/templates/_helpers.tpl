{{- define "webknossos.secretName" -}}
{{- required "webknossos.existingSecret must be set to a pre-existing Kubernetes Secret name (see docs/webknossos.md)" .Values.existingSecret -}}
{{- end -}}

{{- define "webknossos.labels" -}}
app.kubernetes.io/part-of: webknossos
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}
