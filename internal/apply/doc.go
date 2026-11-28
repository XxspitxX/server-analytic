// Package apply implementa el modo Apply: aplica UNA solución del plan en el servidor, solo
// cuando el operador lo pide (constitución v2.0.0, Principio III). Es el único paquete,
// además de outfs y sysexec, autorizado a ejecutar comandos que modifican el sistema.
//
// Salvaguardas obligatorias (todas):
//  1. Operador presente: terminal interactiva; nunca desde tareas programadas ni sin TTY.
//  2. Una solución a la vez: no existe "aplicar todas".
//  3. Vista previa del argv exacto y confirmación escribiendo el ID de la solución.
//  4. Solo acciones embebidas en este paquete; nunca comandos del reporte, de la base ni del
//     operador.
//  5. Sin inyección: parámetros validados contra el inventario y una lista estricta de
//     caracteres; exec sin shell, argumentos separados.
//  6. Se detiene ante el primer error.
//  7. Verificación y re-análisis (en memoria) de los dominios afectados.
//  8. Registro auditable (actions.ndjson, 0600, solo agregar).
//  9. Malware a cuarentena (nunca se borra); advertencia de impacto en acciones delicadas.
//
// 10. Desactivable: --no-apply, SA_NO_APPLY, archivo no-apply y política del servidor.
//
// El análisis (scan) nunca importa este paquete (tests/nonet).
package apply
