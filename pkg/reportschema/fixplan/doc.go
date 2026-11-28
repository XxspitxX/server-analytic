// Package fixplan convierte hallazgos en un plan de soluciones: agrupa en una sola solución
// todos los hallazgos que se corrigen con la misma acción (mismo paquete o dependencia, mismo
// componente con malware, mismo puerto, mismo archivo de configuración), con un ID estable
// entre análisis (constitución v2.0.0, Principio IV; specs/003-progress-fix-plan).
//
// Vive dentro del módulo pkg/reportschema, compatible con Go 1.20, porque el flavor legacy
// también lo usa. No usar APIs posteriores a Go 1.20 (sin slices, maps ni min/max builtin).
package fixplan
