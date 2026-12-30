{{- define "cryptbridge.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ .Values.image.tag }}
{{- end -}}
{{- end -}}

{{- define "cryptbridge.labels" -}}
app.kubernetes.io/name: cryptbridge-csi
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
