use super::*;

#[test]
fn agent_tags_do_not_collide_with_hub_tags_or_epochs() {
    let t = agent_tag();
    assert!(is_agent_tag(t));
    assert!(!crate::project_hub::is_hub_tag(t));
    assert!(!is_agent_tag(crate::project_hub::HUB_TAG | 5));
    assert!(!is_agent_tag(42), "a tab epoch is not an agent tag");
}
