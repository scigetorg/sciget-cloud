{{/* The namespaces of charts/tre that have claims. tre-run has none. */}}
{{- define "tre-storage.namespaces" -}}
{{- list "tre" "tre-data" "tre-airlock" | toJson -}}
{{- end -}}

{{- define "tre-storage.labels" -}}
app.kubernetes.io/part-of: tre-storage
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/* No message has a key in it. */}}
{{- define "tre-storage.guards" -}}
{{- if .Values.sops -}}
{{- fail "SOPS-encrypted values file was not decrypted by helm-secrets before rendering charts/tre-storage!" -}}
{{- end -}}
{{- $driver := index .Values "cryptbridge-csi" -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" (toString $driver.image.digest)) -}}
{{- fail "charts/tre-storage: cryptbridge-csi.image.digest must be the sha256:<64-hex> digest of the published image" -}}
{{- end -}}
{{- if not (regexMatch "^[1-9][0-9]{0,2}$" (toString $driver.node.maxVolumes)) -}}
{{- fail "charts/tre-storage: cryptbridge-csi.node.maxVolumes must be set to a whole number from 1 to 999" -}}
{{- end -}}
{{- range $name := list "volumeType" "availabilityZone" -}}
{{- $value := index $.Values $name -}}
{{- if or (not (kindIs "string" $value)) (not $value) -}}
{{- fail (printf "charts/tre-storage: %s must be set to a text" $name) -}}
{{- end -}}
{{- end -}}
{{- $namespaces := include "tre-storage.namespaces" . | fromJsonArray -}}
{{- $keys := default dict .Values.keys -}}
{{- range $name := keys $keys | sortAlpha -}}
{{- if not (has $name $namespaces) -}}
{{- fail (printf "charts/tre-storage: keys must have only %s" (join ", " $namespaces)) -}}
{{- end -}}
{{- end -}}
{{- $seen := dict -}}
{{- range $namespace := $namespaces -}}
{{- $key := index $keys $namespace -}}
{{- /* The driver asks for 32 characters, 8 of them different, and ignores whitespace around them. */ -}}
{{- if not (and (kindIs "string" $key) (regexMatch "^[!-~]{32,}$" (toString $key)) (ge (len (splitList "" (toString $key) | uniq)) 8)) -}}
{{- fail (printf "charts/tre-storage: keys.%s must be a text of at least 32 printable ASCII characters without a space, 8 of them different" $namespace) -}}
{{- end -}}
{{- if hasKey $seen $key -}}
{{- fail (printf "charts/tre-storage: keys.%s must not be the key of another namespace" $namespace) -}}
{{- end -}}
{{- $_ := set $seen $key true -}}
{{- end -}}
{{- end -}}
