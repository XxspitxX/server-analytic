// Package trustbaseline consume offline, de solo lectura y sin IA, los datos versionados de
// reducción de falsos positivos (spec 013): la lista de exclusión de directorios de
// desarrollo/herramientas/propios y el baseline de confianza de componentes del SO. La curación
// (con IA opcional) ocurre en el build (dbbuilder/trustcurate), nunca aquí.
package trustbaseline
