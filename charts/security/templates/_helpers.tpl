{{- define "security.validateEnableComponent" -}}
{{- $ec := .Values.enableComponent -}}
{{- if and (hasKey .Values "enableComponent") (ne $ec nil) (not (kindIs "map" $ec)) -}}
{{- fail "enableComponent must be a mapping" -}}
{{- end -}}
{{- $map := $ec | default dict -}}
{{- range $k, $v := $map -}}
{{- if not (kindIs "bool" $v) -}}
{{- fail (printf "enableComponent.%s must be a boolean (got %s)" $k (kindOf $v)) -}}
{{- end -}}
{{- end -}}
{{- end -}}
