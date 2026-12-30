{{/* The namespaces of charts/tre that have claims. tre-run has none. */}}
{{- define "tre-storage.namespaces" -}}
{{- list "tre" "tre-data" "tre-airlock" | toJson -}}
{{- end -}}

{{- define "tre-storage.labels" -}}
app.kubernetes.io/part-of: tre-storage
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/* What must stay as values.yaml has it. The SOPS file is a values file too, and could
otherwise move the keys into another namespace, or drop the protection of the class. */}}
{{- define "tre-storage.fixed" -}}
{{- dict
  "driverName" "cryptbridge.csi.local"
  "unverifiedBackingDrivers" list
  "storageClass" (dict
    "enabled" true
    "name" "tre-luks"
    "baseStorageClass" "tre-luks-backing"
    "fsType" "ext4"
    "secretName" "${pvc.namespace}"
    "secretNamespace" "tre-storage-keys"
    "reclaimPolicy" "Retain"
    "annotations" (dict
      "argocd.argoproj.io/sync-options" "Prune=false,Delete=false"
      "argocd.argoproj.io/sync-wave" "1"))
  | toJson -}}
{{- end -}}

{{/* A second layer. The driver's chart quotes its texts. If a new one is not quoted, a line
break in it would add YAML of its own, such as another container. YAML also breaks lines at
U+0085, U+2028 and U+2029. */}}
{{- define "tre-storage.oneLine" -}}
{{- $path := .path -}}
{{- if kindIs "map" .value -}}
{{- range $key, $item := .value -}}
{{- include "tre-storage.oneLine" (dict "path" (printf "a key of %s" $path) "value" $key) -}}
{{- include "tre-storage.oneLine" (dict "path" (printf "%s.%s" $path $key) "value" $item) -}}
{{- end -}}
{{- else if kindIs "slice" .value -}}
{{- range $item := .value -}}
{{- include "tre-storage.oneLine" (dict "path" $path "value" $item) -}}
{{- end -}}
{{- else if and (kindIs "string" .value) (regexMatch `[\x00-\x1f\x7f-\x9f\x{2028}\x{2029}]` .value) -}}
{{- fail (printf "charts/tre-storage: %s must have no line break or other control character" $path) -}}
{{- end -}}
{{- end -}}

{{/* No message has a key in it. */}}
{{- define "tre-storage.guards" -}}
{{- if .Values.sops -}}
{{- fail "SOPS-encrypted values file was not decrypted by helm-secrets before rendering charts/tre-storage!" -}}
{{- end -}}
{{- $driver := index .Values "cryptbridge-csi" -}}
{{- include "tre-storage.oneLine" (dict "path" "cryptbridge-csi" "value" $driver) -}}
{{- range $name, $value := include "tre-storage.fixed" . | fromJson -}}
{{- if ne (toJson $value) (toJson (index $driver $name)) -}}
{{- fail (printf "charts/tre-storage: cryptbridge-csi.%s must stay as charts/tre-storage/values.yaml has it" $name) -}}
{{- end -}}
{{- end -}}
{{- $images := dict "image" (printf "%s@%s" (toString $driver.image.repository) (toString $driver.image.digest)) -}}
{{- range $name := list "provisioner" "attacher" "resizer" "registrar" "liveness" | concat (keys $driver.sidecars) | uniq -}}
{{- $_ := set $images (printf "sidecars.%s" $name) (toString (index $driver.sidecars $name)) -}}
{{- end -}}
{{- range $name, $image := $images -}}
{{- if not (regexMatch "^[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[a-f0-9]{64}$" $image) -}}
{{- fail (printf "charts/tre-storage: cryptbridge-csi.%s must be pinned by its sha256:<64-hex> digest" $name) -}}
{{- end -}}
{{- end -}}
{{- if not (has $driver.image.pullPolicy (list "Always" "IfNotPresent" "Never")) -}}
{{- fail "charts/tre-storage: cryptbridge-csi.image.pullPolicy must be Always, IfNotPresent or Never" -}}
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
