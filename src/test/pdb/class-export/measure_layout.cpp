// Measure the named fields an analyst applies to this test program. The exporter recovers
// inheritance and virtual table placement independently from the original executable.
#include "class_export.cpp"
#include <cstdint>
#include <cstdio>

template<typename T>
void type(const char *name, const T &) {
    std::printf("type %s %zu\n", name, sizeof(T));
}

template<typename T, typename M>
void field(const char *owner, const T &object, const char *name, const char *kind, const M &member) {
    auto offset = reinterpret_cast<std::uintptr_t>(&member) - reinterpret_cast<std::uintptr_t>(&object);
    std::printf("field %s %s %s %zu\n", owner, name, kind, static_cast<std::size_t>(offset));
}

int main() {
    left::Tag left{};
    right::Tag right{};
    shapes::Base base{};
    shapes::Single single{};
    shapes::Label label{};
    shapes::Shared shared{};
    shapes::LeftArm leftArm{};
    shapes::RightArm rightArm{};
    shapes::Drawing drawing{};
    shapes::Root root{};
    shapes::Trunk trunk{};
    shapes::Crown crown{};
    type("left::Tag", left);
    field("left::Tag", left, "value", "int", left.value);
    type("right::Tag", right);
    field("right::Tag", right, "value", "int", right.value);
    field("right::Tag", right, "generation", "int", right.generation);
    type("shapes::Base", base);
    field("shapes::Base", base, "id", "int", base.id);
    type("shapes::Single", single);
    field("shapes::Single", single, "height", "int", single.height);
    type("shapes::Label", label);
    field("shapes::Label", label, "code", "int", label.code);
    type("shapes::Shared", shared);
    field("shapes::Shared", shared, "version", "int", shared.version);
    type("shapes::LeftArm", leftArm);
    field("shapes::LeftArm", leftArm, "first", "int", leftArm.first);
    type("shapes::RightArm", rightArm);
    field("shapes::RightArm", rightArm, "second", "int", rightArm.second);
    type("shapes::Drawing", drawing);
    field("shapes::Drawing", drawing, "left_tag", "left::Tag", drawing.left_tag);
    field("shapes::Drawing", drawing, "right_tag", "right::Tag", drawing.right_tag);
    type("shapes::Root", root);
    field("shapes::Root", root, "origin", "int", root.origin);
    type("shapes::Trunk", trunk);
    field("shapes::Trunk", trunk, "ring", "int", trunk.ring);
    type("shapes::Crown", crown);
    field("shapes::Crown", crown, "leaf", "int", crown.leaf);
}
