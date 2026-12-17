"""Módulo de Form Tester para CyberAudit Pro."""

import asyncio
import random
import string
from typing import List, Dict, Any, Optional
from datetime import datetime
from dataclasses import dataclass

from playwright.async_api import Page, ElementHandle

from cyberaudit.core.base import QualityModule
from cyberaudit.core.config import get_config
from cyberaudit.core.logging import get_logger
from cyberaudit.db.database import Finding, FindingSeverity


@dataclass
class FormField:
    """Campo de formulario."""
    name: str
    type: str
    tag: str
    required: bool
    placeholder: str
    value: str
    selectors: List[str]  # Selectores CSS para localizar el campo


@dataclass
class FormData:
    """Datos de un formulario."""
    action: str
    method: str
    enctype: str
    fields: List[FormField]
    submit_selector: Optional[str] = None


class FormTesterModule(QualityModule):
    """Validador automático de formularios."""

    # Datos de prueba por tipo de campo
    TEST_DATA = {
        "text": "Test input",
        "email": "test@example.com",
        "password": "TestPass123!",
        "tel": "+1234567890",
        "url": "https://example.com",
        "number": "42",
        "date": "2026-12-15",
        "datetime-local": "2026-12-15T10:30",
        "search": "search query",
        "textarea": "Test message content",
        "select": "",  # Se maneja especialmente
        "checkbox": "on",
        "radio": "on",
        "file": "",  # No se puede probar fácilmente sin archivo real
        "hidden": "test",
        "submit": "",
        "button": "",
    }

    # Datos inválidos para probar validación
    INVALID_DATA = {
        "email": "not-an-email",
        "url": "not-a-url",
        "number": "not-a-number",
        "tel": "abc",
        "date": "invalid-date",
    }

    def __init__(self, scan_id: int, target_url: str, config_override: Dict[str, Any] | None = None):
        super().__init__(scan_id, target_url, config_override)
        self.page: Optional[Page] = None
        self.forms_tested: List[Dict] = []

    @property
    def module_name(self) -> str:
        return "form_tester"

    async def run(self):
        self.logger.info(f"Iniciando Form Tester en: {self.target_url}")

        if not self._is_enabled("quality.form_tester"):
            self.logger.info("Form Tester deshabilitado en configuración")
            self.result.mark_completed(success=True)
            return self.result

        config = self._get_config("quality.form_tester")

        try:
            await self._init_page()

            # Descubrir formularios
            forms = await self._discover_forms()

            self.logger.info(f"Encontrados {len(forms)} formularios para probar")

            # Probar cada formulario
            for form in forms:
                await self._test_form(form, config)

            self._process_results()

            self.result.metadata = {
                "forms_found": len(forms),
                "forms_tested": len(self.forms_tested),
                "forms_with_errors": sum(1 for f in self.forms_tested if f.get("has_errors")),
                "total_fields_tested": sum(len(f.get("fields", [])) for f in self.forms_tested),
            }

            self.result.mark_completed(success=True)
            self.logger.info(f"Form Tester completado: {len(forms)} formularios probados")

        except Exception as e:
            self.logger.error(f"Error en Form Tester: {e}")
            self.result.mark_completed(success=False, error=str(e))
        finally:
            await self._close_browser()

        return self.result

    async def _init_page(self):
        """Inicializa navegador."""
        from playwright.async_api import async_playwright

        playwright = await async_playwright().start()
        browser = await playwright.chromium.launch(
            headless=True,
            args=["--disable-blink-features=AutomationControlled", "--no-sandbox"]
        )
        context = await browser.new_context(
            user_agent=self.config.app.user_agent,
            viewport={"width": 1280, "height": 720},
            ignore_https_errors=True,
        )
        self.page = await context.new_page()

        self._playwright = playwright
        self._browser = browser
        self._context = context

    async def _discover_forms(self) -> List[FormData]:
        """Descubre todos los formularios en la página."""
        if not self.page:
            return []

        try:
            await self.page.goto(self.target_url, wait_until="networkidle", timeout=30000)
        except Exception as e:
            self.logger.warning(f"No se pudo cargar página para form tester: {e}")
            return []

        forms = []
        form_elements = await self.page.query_selector_all("form")

        for form_el in form_elements:
            form_data = await self._extract_form_data(form_el)
            if form_data and form_data.fields:
                forms.append(form_data)

        return forms

    async def _extract_form_data(self, form_el: ElementHandle) -> Optional[FormData]:
        """Extrae datos de un formulario."""
        try:
            action = await form_el.get_attribute("action") or ""
            method = (await form_el.get_attribute("method") or "GET").upper()
            enctype = await form_el.get_attribute("enctype") or "application/x-www-form-urlencoded"

            # Resolver action relativa
            if action and not action.startswith(("http://", "https://")):
                action = urljoin(self.target_url, action)
            elif not action:
                action = self.target_url

            fields = []
            inputs = await form_el.query_selector_all("input, select, textarea")

            for inp in inputs:
                tag = await inp.evaluate("el => el.tagName.toLowerCase()")
                field_type = await inp.get_attribute("type") or ("text" if tag == "input" else tag)
                name = await inp.get_attribute("name")
                required = await inp.get_attribute("required") is not None
                placeholder = await inp.get_attribute("placeholder") or ""
                value = await inp.get_attribute("value") or ""

                if not name:
                    continue  # Campos sin name no se envían

                # Generar selectores para localizar el campo
                selectors = await self._generate_selectors(inp, name)

                fields.append(FormField(
                    name=name,
                    type=field_type,
                    tag=tag,
                    required=required,
                    placeholder=placeholder,
                    value=value,
                    selectors=selectors,
                ))

            # Buscar botón de submit
            submit_selector = None
            submit_btn = await form_el.query_selector('button[type="submit"], input[type="submit"]')
            if submit_btn:
                submit_selector = await self._generate_selector(submit_btn)

            return FormData(
                action=action,
                method=method,
                enctype=enctype,
                fields=fields,
                submit_selector=submit_selector,
            )

        except Exception as e:
            self.logger.debug(f"Error extrayendo formulario: {e}")
            return None

    async def _generate_selectors(self, element: ElementHandle, name: str) -> List[str]:
        """Genera múltiples selectores para un elemento."""
        selectors = [f'[name="{name}"]']

        # ID
        id_val = await element.get_attribute("id")
        if id_val:
            selectors.append(f"#{id_val}")

        # Clases
        class_val = await element.get_attribute("class")
        if class_val:
            classes = class_val.split()
            for cls in classes[:2]:  # Max 2 clases
                if cls and not cls.startswith(("ng-", "data-", "vue-")):
                    selectors.append(f'.{cls}[name="{name}"]')

        return selectors

    async def _generate_selector(self, element: ElementHandle) -> str:
        """Genera selector para un elemento."""
        id_val = await element.get_attribute("id")
        if id_val:
            return f"#{id_val}"

        name = await element.get_attribute("name")
        if name:
            return f'[name="{name}"]'

        # Fallback: selector genérico
        tag = await element.evaluate("el => el.tagName.toLowerCase()")
        type_val = await element.get_attribute("type")
        if type_val:
            return f'{tag}[type="{type_val}"]'
        return tag

    async def _test_form(self, form: FormData, config) -> None:
        """Prueba un formulario individual."""
        test_required = self._get_config("quality.form_tester.test_required_fields", True)
        test_validation = self._get_config("quality.form_tester.test_validation", True)
        test_submission = self._get_config("quality.form_tester.test_submission", True)
        timeout = self._get_config("quality.form_tester.timeout_seconds", 15) * 1000

        form_result = {
            "action": form.action,
            "method": form.method,
            "fields_count": len(form.fields),
            "required_fields": sum(1 for f in form.fields if f.required),
            "has_errors": False,
            "errors": [],
            "fields": [],
        }

        # 1. Verificar campos requeridos
        if test_required:
            missing_required = [f for f in form.fields if f.required and not f.value]
            for field in missing_required:
                form_result["has_errors"] = True
                form_result["errors"].append({
                    "type": "missing_required",
                    "field": field.name,
                    "message": f"Campo requerido '{field.name}' sin valor por defecto",
                })
                self.add_finding(
                    category="form_missing_required",
                    title=f"Campo requerido sin valor: {field.name}",
                    description=f"El formulario en {form.action} tiene campo requerido '{field.name}' sin valor por defecto",
                    severity=FindingSeverity.MEDIUM,
                    evidence={"form_action": form.action, "field_name": field.name, "field_type": field.type},
                    recommendation="Proporcionar valor por defecto o validar en cliente/servidor.",
                )

        # 2. Llenar formulario con datos de prueba
        filled_data = {}
        for field in form.fields:
            test_value = self._get_test_value(field)
            filled_data[field.name] = test_value

            # Intentar llenar el campo
            success = await self._fill_field(field, test_value)
            form_result["fields"].append({
                "name": field.name,
                "type": field.type,
                "required": field.required,
                "test_value": test_value,
                "filled": success,
            })

        # 3. Probar validación con datos inválidos
        if test_validation:
            await self._test_validation(form, form_result)

        # 4. Probar envío
        if test_submission:
            submit_result = await self._test_submission(form, filled_data, timeout)
            form_result["submission"] = submit_result

            if not submit_result.get("success"):
                form_result["has_errors"] = True

        self.forms_tested.append(form_result)

    def _get_test_value(self, field: FormField) -> str:
        """Obtiene valor de prueba para un campo."""
        # Usar valor por defecto si existe
        if field.value:
            return field.value

        # Usar datos de prueba según tipo
        return self.TEST_DATA.get(field.type, "test")

    async def _fill_field(self, field: FormField, value: str) -> bool:
        """Llena un campo en el formulario."""
        if not self.page:
            return False

        # Probar selectores en orden
        for selector in field.selectors:
            try:
                element = await self.page.query_selector(selector)
                if not element:
                    continue

                tag = field.tag
                field_type = field.type

                if tag == "select":
                    # Para select, intentar seleccionar por valor o índice
                    try:
                        await element.select_option(value=value)
                        return True
                    except Exception:
                        # Intentar primer opción
                        options = await element.query_selector_all("option")
                        if options:
                            await options[0].click()
                            return True

                elif field_type in ("checkbox", "radio"):
                    if value:
                        await element.check()
                    else:
                        await element.uncheck()
                    return True

                elif field_type == "file":
                    # No se puede probar sin archivo real
                    return False

                else:
                    # Input normal, textarea
                    await element.fill(value)
                    return True

            except Exception:
                continue

        return False

    async def _test_validation(self, form: FormData, form_result: Dict):
        """Prueba validación con datos inválidos."""
        for field in form.fields:
            if field.type in self.INVALID_DATA:
                invalid_value = self.INVALID_DATA[field.type]

                # Llenar con valor inválido
                await self._fill_field(field, invalid_value)

                # Verificar si el formulario muestra error de validación
                # (Esto es heurístico - buscar mensajes de error, clases CSS, etc.)
                has_validation_error = await self._check_validation_error(field)

                if not has_validation_error and field.required:
                    form_result["has_errors"] = True
                    form_result["errors"].append({
                        "type": "no_validation",
                        "field": field.name,
                        "message": f"Campo '{field.name}' (tipo {field.type}) no valida entrada inválida: {invalid_value}",
                    })
                    self.add_finding(
                        category="form_no_validation",
                        title=f"Validación faltante en campo: {field.name}",
                        description=f"El campo '{field.name}' tipo {field.type} acepta valor inválido sin mostrar error",
                        severity=FindingSeverity.MEDIUM,
                        evidence={
                            "form_action": form.action,
                            "field_name": field.name,
                            "field_type": field.type,
                            "invalid_value": invalid_value,
                        },
                        recommendation="Implementar validación tanto en cliente (HTML5/JS) como en servidor.",
                    )

                # Restaurar valor válido
                await self._fill_field(field, self._get_test_value(field))

    async def _check_validation_error(self, field: FormField) -> bool:
        """Verifica si hay error de validación visible para un campo."""
        if not self.page:
            return False

        try:
            # Buscar mensajes de error comunes cerca del campo
            selectors = [
                f'{field.selectors[0]}:invalid',
                f'{field.selectors[0]}[aria-invalid="true"]',
                f'.error:has({field.selectors[0]})',
                f'{field.selectors[0]} + .error',
                f'{field.selectors[0]} ~ .error',
                f'[data-error-for="{field.name}"]',
            ]

            for sel in selectors:
                elements = await self.page.query_selector_all(sel)
                if elements:
                    return True

            # Verificar constraint validation API
            is_valid = await self.page.evaluate(f"""
                () => {{
                    const el = document.querySelector('{field.selectors[0]}');
                    return el ? el.checkValidity() : true;
                }}
            """)
            return not is_valid

        except Exception:
            return False

    async def _test_submission(self, form: FormData, data: Dict, timeout: int) -> Dict:
        """Prueba envío del formulario."""
        result = {
            "success": False,
            "status_code": None,
            "response_url": None,
            "error": None,
            "redirected": False,
        }

        try:
            # Interceptar petición de envío
            submit_promise = asyncio.Future()

            async def on_request(request):
                if request.url == form.action or request.url.startswith(form.action.rstrip("/")):
                    if request.method == form.method:
                        submit_promise.set_result({
                            "url": request.url,
                            "method": request.method,
                            "post_data": request.post_data,
                            "headers": dict(request.headers),
                        })

            self.page.on("request", on_request)

            # Hacer click en submit
            if form.submit_selector:
                await self.page.click(form.submit_selector)
            else:
                # Intentar submit via Enter en primer campo
                first_field = form.fields[0] if form.fields else None
                if first_field and first_field.selectors:
                    await self.page.press(first_field.selectors[0], "Enter")

            # Esperar navegación o respuesta
            try:
                await self.page.wait_for_load_state("networkidle", timeout=timeout)
            except Exception:
                pass

            # Obtener resultado
            if not submit_promise.done():
                submit_promise.set_result(None)

            request_info = await submit_promise

            # Verificar respuesta
            result["response_url"] = self.page.url
            result["redirected"] = self.page.url != self.target_url

            # Verificar si hubo éxito (heurístico)
            # - No hay errores de consola críticos
            # - Página cambió o hay mensaje de éxito
            console_errors = []
            self.page.on("console", lambda msg: console_errors.append(msg) if msg.type == "error" else None)

            # Verificar status code si es posible (requiere interceptar response)
            result["success"] = result["redirected"] or len(console_errors) == 0

            if not result["success"]:
                result["error"] = "Envío falló o no hubo confirmación de éxito"

        except Exception as e:
            result["error"] = str(e)
            result["success"] = False
        finally:
            # Remover listener
            self.page.remove_listener("request", on_request)

        return result

    def _process_results(self):
        """Procesa resultados y crea hallazgos."""
        for form_result in self.forms_tested:
            if form_result.get("has_errors"):
                self.add_finding(
                    category="form_issues",
                    title=f"Problemas en formulario: {form_result['action']}",
                    description=f"Formulario con {len(form_result['errors'])} problemas detectados",
                    severity=FindingSeverity.MEDIUM,
                    evidence={
                        "action": form_result["action"],
                        "method": form_result["method"],
                        "errors": form_result["errors"],
                        "submission": form_result.get("submission"),
                    },
                    recommendation="Revisar y corregir problemas de validación, campos requeridos y envío del formulario.",
                )

            # Verificar específicamente envíos fallidos
            submission = form_result.get("submission")
            if submission and not submission.get("success"):
                self.add_finding(
                    category="form_submission_failed",
                    title=f"Formulario no envía correctamente: {form_result['action']}",
                    description=f"El envío del formulario falló: {submission.get('error', 'Sin confirmación de éxito')}",
                    severity=FindingSeverity.HIGH,
                    evidence={
                        "action": form_result["action"],
                        "method": form_result["method"],
                        "submission_result": submission,
                    },
                    recommendation="Verificar endpoint del formulario, CORS, CSRF, y manejo de errores en servidor.",
                )

    async def _close_browser(self):
        """Cierra navegador."""
        if hasattr(self, '_context') and self._context:
            await self._context.close()
        if hasattr(self, '_browser') and self._browser:
            await self._browser.close()
        if hasattr(self, '_playwright') and self._playwright:
            await self._playwright.stop()


# Importar urljoin al final
from urllib.parse import urljoin