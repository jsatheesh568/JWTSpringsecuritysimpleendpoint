package com.springsecurity.studentDemo.web;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/students")
public class StudentController {

    // Simple GET protected endpoint returning sample students
    @GetMapping
    public List<Student> all(@AuthenticationPrincipal UserDetails user) {
        // @AuthenticationPrincipal injects the authenticated UserDetails from SecurityContext
        return List.of(
                new Student(1, "Alice", "Computer Science"),
                new Student(2, "Bob", "Mathematics"),
                new Student(3, "Carol", "Physics")
        );
    }

    public static record Student(int id, String name, String major) {}
}

