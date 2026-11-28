# Specification Quality Checklist: Resolución guiada paso a paso en la terminal

**Purpose**: Validate specification completeness and quality before proceeding to planning
**Created**: 2026-11-20
**Feature**: [spec.md](../spec.md)

## Content Quality

- [x] No implementation details (languages, frameworks, APIs)
- [x] Focused on user value and business needs
- [x] Written for non-technical stakeholders
- [x] All mandatory sections completed

## Requirement Completeness

- [x] No [NEEDS CLARIFICATION] markers remain
- [x] Requirements are testable and unambiguous
- [x] Success criteria are measurable
- [x] Success criteria are technology-agnostic (no implementation details)
- [x] All acceptance scenarios are defined
- [x] Edge cases are identified
- [x] Scope is clearly bounded
- [x] Dependencies and assumptions identified

## Feature Readiness

- [x] All functional requirements have clear acceptance criteria
- [x] User scenarios cover primary flows
- [x] Feature meets measurable outcomes defined in Success Criteria
- [x] No implementation details leak into specification

## Notes

- Sin aclaraciones pendientes: la constitución v2.2.0 (IV "Resolución guiada paso a paso" y III
  "Modo paso a paso") fija las decisiones de gobierno.
- Decisiones tomadas por defecto:
  - los pasos salen de las plantillas de remediación existentes;
  - un paso de guía que coincide con una acción interna se muestra como un solo paso ejecutable;
  - una interrupción reinicia la sesión siguiente desde el paso 1, mostrando lo ya hecho;
  - sin Apply o sin privilegios, todos los pasos son manuales;
  - el binario legacy no tiene sesión interactiva.
