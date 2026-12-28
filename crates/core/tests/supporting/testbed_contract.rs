use anywhere_test_support::testbed::Testbed;

#[test]
fn quic_service_offers_what_the_tests_know() {
    let Some(testbed) = Testbed::shared() else {
        return;
    };
    let disagreements = testbed.quic.disagreements();

    assert!(disagreements.is_empty(), "{}", disagreements.join("\n"));
}
