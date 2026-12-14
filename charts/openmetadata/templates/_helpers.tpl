{{- define "openmetadata.secretName" -}}
{{- required "openmetadata.existingSecret must be set to a pre-existing Kubernetes Secret name (see docs/openmetadata.md)" .Values.existingSecret -}}
{{- end -}}

{{- define "openmetadata.labels" -}}
app.kubernetes.io/part-of: openmetadata
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}
