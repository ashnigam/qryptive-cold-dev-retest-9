{{- define "orders.fullname" -}}
{{ .Release.Name }}-{{ .Chart.Name }}
{{- end -}}
