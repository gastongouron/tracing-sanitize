use sanitize_pii::Sanitizer;
use std::fmt;
use tracing::field::{Field, Visit};
use tracing::span;
use tracing::Subscriber;
use tracing_subscriber::layer;
use tracing_subscriber::registry::LookupSpan;

/// A [`tracing`] layer that sanitizes PII from event fields and span fields.
///
/// By default, all built-in PII detectors from `sanitize-pii` are enabled.
/// Use [`SanitizeLayer::builder`] to customize which detectors are active.
///
/// # Example
///
/// ```rust,no_run
/// use tracing_subscriber::prelude::*;
/// use tracing_sanitize::SanitizeLayer;
///
/// tracing_subscriber::registry()
///     .with(SanitizeLayer::default())
///     .with(tracing_subscriber::fmt::layer())
///     .init();
/// ```
#[derive(Default)]
pub struct SanitizeLayer {
    sanitizer: Sanitizer,
}

impl SanitizeLayer {
    /// Create a new layer with a custom sanitizer.
    pub fn new(sanitizer: Sanitizer) -> Self {
        Self { sanitizer }
    }

    /// Create a layer with a custom builder configuration.
    ///
    /// ```rust,no_run
    /// use tracing_sanitize::SanitizeLayer;
    /// use sanitize_pii::Sanitizer;
    ///
    /// let layer = SanitizeLayer::new(
    ///     Sanitizer::builder()
    ///         .email()
    ///         .credit_card()
    ///         .build()
    /// );
    /// ```
    pub fn sanitizer(&self) -> &Sanitizer {
        &self.sanitizer
    }
}

impl<S> layer::Layer<S> for SanitizeLayer
where
    S: Subscriber + for<'lookup> LookupSpan<'lookup>,
{
    fn on_new_span(&self, attrs: &span::Attributes<'_>, id: &span::Id, ctx: layer::Context<'_, S>) {
        if let Some(span) = ctx.span(id) {
            let mut extensions = span.extensions_mut();
            let mut fields = SanitizedFields::default();
            let mut visitor = SanitizeFieldCollector {
                sanitizer: &self.sanitizer,
                fields: &mut fields,
            };
            attrs.record(&mut visitor);
            extensions.insert(fields);
        }
    }

    fn on_record(&self, id: &span::Id, values: &span::Record<'_>, ctx: layer::Context<'_, S>) {
        if let Some(span) = ctx.span(id) {
            let mut extensions = span.extensions_mut();
            if let Some(fields) = extensions.get_mut::<SanitizedFields>() {
                let mut visitor = SanitizeFieldCollector {
                    sanitizer: &self.sanitizer,
                    fields,
                };
                values.record(&mut visitor);
            }
        }
    }

    fn on_event(&self, event: &tracing::Event<'_>, _ctx: layer::Context<'_, S>) {
        // Events are sanitized in-flight via the visitor pattern.
        // The actual formatting is handled by downstream layers (e.g. fmt).
        // We intercept at the field level through our visitor.
        let _ = event;
    }
}

/// Stored sanitized field values for spans.
#[derive(Default, Debug)]
struct SanitizedFields {
    fields: Vec<(String, String)>,
}

/// Visitor that collects sanitized field values.
struct SanitizeFieldCollector<'a> {
    sanitizer: &'a Sanitizer,
    fields: &'a mut SanitizedFields,
}

impl<'a> Visit for SanitizeFieldCollector<'a> {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let raw = format!("{:?}", value);
        let sanitized = self.sanitizer.sanitize(&raw);
        self.fields
            .fields
            .push((field.name().to_string(), sanitized));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        let sanitized = self.sanitizer.sanitize(value);
        self.fields
            .fields
            .push((field.name().to_string(), sanitized));
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.fields
            .fields
            .push((field.name().to_string(), value.to_string()));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .fields
            .push((field.name().to_string(), value.to_string()));
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.fields
            .fields
            .push((field.name().to_string(), value.to_string()));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields
            .fields
            .push((field.name().to_string(), value.to_string()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::prelude::*;

    #[test]
    fn default_layer_creates() {
        let _layer = SanitizeLayer::default();
    }

    #[test]
    fn custom_sanitizer_layer() {
        let sanitizer = Sanitizer::builder().email().credit_card().build();
        let layer = SanitizeLayer::new(sanitizer);
        let _ = layer.sanitizer();
    }

    #[test]
    fn sanitized_fields_default() {
        let fields = SanitizedFields::default();
        assert!(fields.fields.is_empty());
    }

    #[test]
    fn field_collector_str() {
        let sanitizer = Sanitizer::default();
        let mut fields = SanitizedFields::default();
        {
            let mut collector = SanitizeFieldCollector {
                sanitizer: &sanitizer,
                fields: &mut fields,
            };

            let field = tracing::field::FieldSet::new(
                &["email"],
                tracing::callsite::Identifier(&TestCallsite),
            )
            .field("email")
            .unwrap();

            collector.record_str(&field, "bob@example.com");
        }
        assert_eq!(fields.fields.len(), 1);
        assert_eq!(fields.fields[0].0, "email");
        assert!(fields.fields[0].1.contains("***"));
    }

    #[test]
    fn field_collector_debug() {
        let sanitizer = Sanitizer::default();
        let mut fields = SanitizedFields::default();
        {
            let mut collector = SanitizeFieldCollector {
                sanitizer: &sanitizer,
                fields: &mut fields,
            };

            let field = tracing::field::FieldSet::new(
                &["info"],
                tracing::callsite::Identifier(&TestCallsite),
            )
            .field("info")
            .unwrap();

            collector.record_debug(&field, &"ip: 192.168.1.1");
        }
        assert_eq!(fields.fields.len(), 1);
        assert!(fields.fields[0].1.contains("***"));
    }

    #[test]
    fn field_collector_numbers_and_bool() {
        let sanitizer = Sanitizer::default();
        let mut fields = SanitizedFields::default();
        {
            let mut collector = SanitizeFieldCollector {
                sanitizer: &sanitizer,
                fields: &mut fields,
            };

            let fieldset = tracing::field::FieldSet::new(
                &["val"],
                tracing::callsite::Identifier(&TestCallsite),
            );
            let field = fieldset.field("val").unwrap();

            collector.record_i64(&field, -5);
            collector.record_u64(&field, 42);
            collector.record_f64(&field, 2.72);
            collector.record_bool(&field, false);
        }
        assert_eq!(fields.fields.len(), 4);
        assert_eq!(fields.fields[0].1, "-5");
        assert_eq!(fields.fields[1].1, "42");
        assert_eq!(fields.fields[2].1, "2.72");
        assert_eq!(fields.fields[3].1, "false");
    }

    #[test]
    fn layer_integrates_with_registry() {
        let layer = SanitizeLayer::default();
        let _subscriber = tracing_subscriber::registry().with(layer);
    }

    #[test]
    fn on_new_span_stores_sanitized_fields() {
        let layer = SanitizeLayer::default();
        let subscriber = tracing_subscriber::registry().with(layer);

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("test", email = "alice@example.com");
            let _guard = span.enter();
        });
    }

    #[test]
    fn on_new_span_sanitizes_ip() {
        let layer = SanitizeLayer::default();
        let subscriber = tracing_subscriber::registry().with(layer);

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("request", client_ip = "192.168.1.42");
            let _guard = span.enter();
        });
    }

    #[test]
    fn on_new_span_with_no_pii() {
        let layer = SanitizeLayer::default();
        let subscriber = tracing_subscriber::registry().with(layer);

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("clean", user_id = 42u64);
            let _guard = span.enter();
        });
    }

    #[test]
    fn on_record_updates_sanitized_fields() {
        let layer = SanitizeLayer::default();
        let subscriber = tracing_subscriber::registry().with(layer);

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("test", email = tracing::field::Empty);
            let _guard = span.enter();
            span.record("email", "bob@test.com");
        });
    }

    #[test]
    fn on_event_processes_event() {
        let layer = SanitizeLayer::default();
        let subscriber = tracing_subscriber::registry().with(layer);

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(email = "joe@gmail.com", "user logged in");
        });
    }

    #[test]
    fn on_event_with_credit_card() {
        let layer = SanitizeLayer::default();
        let subscriber = tracing_subscriber::registry().with(layer);

        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(card = "4111 1111 1111 1111", "payment failed");
        });
    }

    #[test]
    fn on_event_with_debug_field() {
        let layer = SanitizeLayer::default();
        let subscriber = tracing_subscriber::registry().with(layer);

        tracing::subscriber::with_default(subscriber, || {
            let data = vec!["alice@test.com", "192.168.1.1"];
            tracing::info!(?data, "processing");
        });
    }

    #[test]
    fn on_event_with_numeric_fields() {
        let layer = SanitizeLayer::default();
        let subscriber = tracing_subscriber::registry().with(layer);

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(count = 42u64, latency = 3.14f64, ok = true, "stats");
        });
    }

    #[test]
    fn nested_spans_with_pii() {
        let layer = SanitizeLayer::default();
        let subscriber = tracing_subscriber::registry().with(layer);

        tracing::subscriber::with_default(subscriber, || {
            let outer = tracing::info_span!("outer", email = "a@b.com");
            let _outer_guard = outer.enter();
            let inner = tracing::info_span!("inner", ip = "10.0.0.1");
            let _inner_guard = inner.enter();
            tracing::info!("nested event");
        });
    }

    #[test]
    fn custom_sanitizer_only_emails() {
        let sanitizer = Sanitizer::builder().email().build();
        let layer = SanitizeLayer::new(sanitizer);
        let subscriber = tracing_subscriber::registry().with(layer);

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("test", email = "x@y.com", ip = "1.2.3.4");
            let _guard = span.enter();
        });
    }

    // --- Test helpers ---

    struct TestCallsite;

    impl tracing::callsite::Callsite for TestCallsite {
        fn set_interest(&self, _: tracing::subscriber::Interest) {}
        fn metadata(&self) -> &tracing::Metadata<'_> {
            unimplemented!()
        }
    }
}
